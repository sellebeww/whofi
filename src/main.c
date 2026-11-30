#include "app.h"

#include <stdio.h>

int main(int argc, char *argv[]) {
    AppContext ctx;
    if (app_init(&ctx, argc, argv) != 0) {
        app_destroy(&ctx);
        return 1;
    }

    app_install_signal_handlers(&ctx);
    int rc = app_run(&ctx);
    app_destroy(&ctx);
    return rc;
}
