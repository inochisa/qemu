#!/bin/sh
# SPEC CPU2017 monitor handshake in the minimal L2 image (no Python installed).
set -eu

action=$1
run_id=$2
control=${M2A_CONTROL:-/mnt/m2actl}
case "$run_id" in
    *[!a-z0-9-]*|'') exit 2 ;;
esac
if test "$action" != hook; then
    benchmark=$3
    case "$benchmark" in
        502.gcc_r|505.mcf_r|519.lbm_r|520.omnetpp_r|531.deepsjeng_r) ;;
        *) exit 2 ;;
    esac
fi

write_marker() {
    stage=$1
    path=$2
    test ! -e "$control/$path"
    printf '{"run_id":"%s","stage":"%s","clock":"L2_REALTIME","time_ns":%s}\n' \
        "$run_id" "$stage" "$(date +%s%N)" > "$control/$path.tmp"
    mv "$control/$path.tmp" "$control/$path"
}

case "$action" in
    hook)
        stage=$3
        case "$stage" in
            pre) marker=pre.ready.json; release=go.json ;;
            post) marker=post.done.json; release=release.json ;;
            *) exit 2 ;;
        esac
        write_marker "$stage" "$marker"
        while :; do
            test ! -e "$control/abort.json" || exit 1
            if test -e "$control/$release"; then
                grep -Fq "\"run_id\": \"$run_id\"" "$control/$release"
                grep -Fq "\"stage\": \"$stage\"" "$control/$release"
                exit 0
            fi
            sleep 0.2
        done
        ;;
    prepare)
        test ! -e "$control/prepared.json"
        if ! getent group 116 >/dev/null; then
            groupadd -g 116 specm2
        fi
        if ! getent passwd 1000 >/dev/null; then
            useradd -m -u 1000 -g 116 specm2
        fi
        test "$(id -u specm2)" = 1000
        test "$(id -g specm2)" = 116
        mkdir -p /spec/tmp
        chgrp 116 /spec/tmp
        chmod 2770 /spec/tmp
        case "$benchmark" in
            502.gcc_r) suite=cpugcc_r ;;
            *) suite=${benchmark#*.} ;;
        esac
        for directory in /spec/tmp /spec/result /spec/config \
            "/spec/benchspec/CPU/$benchmark/run"; do
            runuser -u specm2 -- test -w "$directory"
        done
        config="/spec/config/m2a-$run_id.cfg"
        test ! -e "$config"
        awk -v id="$run_id" '
            /^ignore_errors[ \t]*=[ \t]*1[ \t]*$/ {
                print "ignore_errors = 0"
                print "monitor_pre_bench = sh /mnt/m2actl/guest.sh hook " id " pre"
                print "monitor_post_bench = sh /mnt/m2actl/guest.sh hook " id " post"
                found++
                next
            }
            { print }
            END { if (found != 1) exit 1 }
        ' /spec/config/test.cfg > "$config"
        binary="/spec/benchspec/CPU/$benchmark/exe/${suite}_base.TEST-64"
        test -f "$binary"
        find /spec/result -maxdepth 1 -type f -printf '%f\n' | sort > "$control/results-before.list"
        config_sha=$(sha256sum "$config" | cut -d ' ' -f 1)
        binary_sha=$(sha256sum "$binary" | cut -d ' ' -f 1)
        printf '{"run_id":"%s","benchmark":"%s","size":"ref","iterations":1,"copies":1,"config_sha256":"%s","binary_sha256":"%s","execution_user":"specm2"}\n' \
            "$run_id" "$benchmark" "$config_sha" "$binary_sha" > "$control/prepared.json.tmp"
        mv "$control/prepared.json.tmp" "$control/prepared.json"
        ;;
    run)
        test -f "$control/prepared.json"
        test ! -e "$control/run.complete.json"
        started=$(date +%s%N)
        set +e
        runuser -u specm2 -- /bin/bash -lc \
            "cd /spec && . ./shrc && exec runcpu --nobuild --action=validate --size=ref --tune=base --iterations=1 --copies=1 --config=m2a-$run_id.cfg $benchmark" \
            > "$control/runcpu.stdout" 2> "$control/runcpu.stderr" < /dev/null
        status=$?
        set -e
        ended=$(date +%s%N)
        printf '{"run_id":"%s","exit_code":%s,"clock":"L2_REALTIME","start_ns":%s,"end_ns":%s}\n' \
            "$run_id" "$status" "$started" "$ended" > "$control/run.complete.json.tmp"
        mv "$control/run.complete.json.tmp" "$control/run.complete.json"
        ;;
    archive)
        test -f "$control/run.complete.json"
        test ! -e "$control/archive.json"
        spec_root=${M2A_SPEC_ROOT:-/spec}
        find "$spec_root/result" -maxdepth 1 -type f -printf '%f\n' | sort > "$control/results-after.list"
        comm -13 "$control/results-before.list" "$control/results-after.list" > "$control/new-results.list"
        score=$(grep '\.txt$' "$control/new-results.list" | tail -n 1)
        mkdir "$control/official-results"
        while IFS= read -r name; do
            case "$name" in
                *.rsf|*.txt|*.csv)
                    cp "$spec_root/result/$name" "$control/official-results/$name"
                    ;;
            esac
        done < "$control/new-results.list"
        (cd "$control/official-results" &&
            find . -maxdepth 1 -type f -print0 | sort -z |
            xargs -0 -r sha256sum) > "$control/official-results.sha256"
        score_file=null
        score_sha=null
        if test -n "$score"; then
            cp "$spec_root/result/$score" "$control/score.txt"
            score_file="\"$score\""
            score_sha="\"$(sha256sum "$control/score.txt" | cut -d ' ' -f 1)\""
        fi
        tar -C "$spec_root" -cf "$control/official-spec.tar" \
            result "benchspec/CPU/$benchmark/run"
        tar_sha=$(sha256sum "$control/official-spec.tar" | cut -d ' ' -f 1)
        status=FAIL
        official_success=false
        if test -n "$score" &&
           grep -q '\.rsf$' "$control/new-results.list" &&
           grep -q '\.csv$' "$control/new-results.list" &&
           grep -Fq "$benchmark" "$control/score.txt" &&
           grep -Fq "Success: 1x$benchmark" "$control/runcpu.stdout" &&
           grep -Fq '"exit_code":0' "$control/run.complete.json"; then
            status=PASS
            official_success=true
        fi
        printf '{"run_id":"%s","status":"%s","score_file":%s,"score_sha256":%s,"official_tar_sha256":"%s","official_success":%s}\n' \
            "$run_id" "$status" "$score_file" "$score_sha" "$tar_sha" "$official_success" > "$control/archive.json.tmp"
        mv "$control/archive.json.tmp" "$control/archive.json"
        ;;
    *) exit 2 ;;
esac
