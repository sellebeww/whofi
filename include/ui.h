#ifndef WHOFI_UI_H
#define WHOFI_UI_H

#include "app.h"
#include "simulator.h"

#include <stdbool.h>

typedef enum {
    UI_VIEW_OVERVIEW = 1,
    UI_VIEW_DEVICES = 2,
    UI_VIEW_TRAFFIC = 3,
    UI_VIEW_ALERTS = 4,
    UI_VIEW_REPORTS = 5,
    UI_VIEW_SETTINGS = 6
} UiView;

typedef struct {
    bool is_tty;
    bool supports_ansi;
    bool supports_utf8;
    int cols;
    int rows;
} TerminalCaps;

void ui_detect_terminal(TerminalCaps *caps, bool force_no_tui, bool force_ascii);

/**
 * Run the interactive ANSI dashboard loop until quit or app_should_stop(app).
 * Pass `sim` when running in simulation mode (allows pause/resume with 'p').
 */
void ui_run_interactive(AppContext *app, SimulatorContext *sim, const TerminalCaps *caps);

/**
 * Non-interactive progress loop (for --no-tui or piped output).
 */
void ui_run_non_interactive(AppContext *app, SimulatorContext *sim);

/* View renderers (internal UI modules) */
void ui_render_header(const AppContext *app, const SimulatorContext *sim,
                      const TerminalCaps *caps, UiView active_view);
void ui_render_menu_bar(const TerminalCaps *caps, UiView active_view,
                        bool is_sim, bool is_paused, const char *flash_msg);
void ui_render_overview(const AppContext *app, const TerminalCaps *caps);
void ui_render_devices(const AppContext *app, const TerminalCaps *caps);
void ui_render_traffic(const AppContext *app, const TerminalCaps *caps);
void ui_render_alerts(const AppContext *app, const TerminalCaps *caps);
void ui_render_reports(const AppContext *app, const TerminalCaps *caps);
void ui_render_settings(const AppContext *app, const TerminalCaps *caps);

#endif /* WHOFI_UI_H */
