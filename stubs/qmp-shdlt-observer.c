/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "qemu/osdep.h"
#include "qapi/error.h"
#include "qapi/qapi-commands-machine.h"

void qmp_x_shdlt_observer_register(ShdltObserverIdentity *context, Error **errp)
{
    error_setg(errp, "SHDLT observation requires a RISC-V TCG target");
}

void qmp_x_shdlt_observer_unregister(ShdltObserverIdentity *context, Error **errp)
{
    error_setg(errp, "SHDLT observation requires a RISC-V TCG target");
}

ShdltObserverSnapshot *qmp_x_query_shdlt_observer(Error **errp)
{
    error_setg(errp, "SHDLT observation requires a RISC-V TCG target");
    return NULL;
}
