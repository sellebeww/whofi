#if defined(__APPLE__)
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE 1
#endif
#elif !defined(_GNU_SOURCE)
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
#endif

#include "ui.h"

#include "analyzer.h"
#include "anomaly.h"
#include "device.h"
#include "report.h"
#include "statistics.h"

#include <ctype.h>
#include <errno.h>
#include <math.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

/* ─────────────────── Terminal helpers ─────────────────── */

void ui_detect_terminal(TerminalCaps *caps, bool force_no_tui, bool force_ascii) {
    if (!caps) return;
    memset(caps, 0, sizeof(*caps));

    caps->is_tty = !force_no_tui && isatty(STDOUT_FILENO) && isatty(STDIN_FILENO);
    caps->supports_ansi = caps->is_tty;
    caps->supports_utf8 = !force_ascii;
    caps->cols = 80;
    caps->rows = 24;

    if (caps->is_tty) {
        struct winsize ws;
        memset(&ws, 0, sizeof(ws));
        if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_col > 0 && ws.ws_row > 0) {
            caps->cols = (int)ws.ws_col;
            caps->rows = (int)ws.ws_row;
        }
    }

    const char *term = getenv("TERM");
    if (term && (strcmp(term, "dumb") == 0 || strcmp(term, "") == 0)) {
        caps->supports_ansi = false;
        caps->supports_utf8 = false;
    }

    const char *lang = getenv("LANG");
    if (lang && strstr(lang, "UTF")) {
        caps->supports_utf8 = !force_ascii;
    }
}

static void tc_clear_screen(void)        { fputs("\033[2J\033[H", stdout); }
static void tc_move(int r, int c)        { printf("\033[%d;%dH", r, c); }
static void tc_hide_cursor(void)         { fputs("\033[?25l", stdout); }
static void tc_show_cursor(void)         { fputs("\033[?25h", stdout); }
static __attribute__((unused)) void tc_reset(void)               { fputs("\033[0m", stdout); }
static __attribute__((unused)) void tc_bold(void)                { fputs("\033[1m", stdout); }
static __attribute__((unused)) void tc_dim(void)                 { fputs("\033[2m", stdout); }
static __attribute__((unused)) void tc_fg(int r, int g, int b)   { printf("\033[38;2;%d;%d;%dm", r, g, b); }
static __attribute__((unused)) void tc_bg(int r, int g, int b)   { printf("\033[48;2;%d;%d;%dm", r, g, b); }

#define C_RESET     "\033[0m"
#define C_BOLD      "\033[1m"
#define C_DIM       "\033[2m"
#define C_BLACK     "\033[38;2;20;20;20m"
#define C_WHITE     "\033[38;2;230;230;230m"
#define C_CYAN      "\033[38;2;0;200;220m"
#define C_BRIGHT_CYAN "\033[38;2;0;240;255m"
#define C_BLUE      "\033[38;2;60;130;220m"
#define C_GREEN     "\033[38;2;80;220;80m"
#define C_YELLOW    "\033[38;2;240;200;40m"
#define C_ORANGE    "\033[38;2;240;140;20m"
#define C_RED       "\033[38;2;230;50;50m"
#define C_MAGENTA   "\033[38;2;200;80;220m"
#define C_GRAY      "\033[38;2;130;130;130m"

#define BG_HEADER   "\033[48;2;10;15;30m"
#define BG_PANEL    "\033[48;2;8;12;25m"
#define BG_BAR      "\033[48;2;15;20;40m"
#define BG_ALERT_H  "\033[48;2;80;10;10m"
#define BG_ALERT_M  "\033[48;2;70;50;5m"
#define BG_ACTIVE   "\033[48;2;0;60;30m"
#define BG_MENU_SEL "\033[48;2;0;100;140m"

static const char *SEV_COLOR[] = {
    C_GRAY,     /* INFO */
    C_CYAN,     /* LOW */
    C_YELLOW,   /* MEDIUM */
    C_ORANGE,   /* HIGH */
    C_RED       /* CRITICAL */
};

static const char *SEV_BG[] = {
    C_RESET,
    C_RESET,
    BG_ALERT_M,
    BG_ALERT_H,
    BG_ALERT_H
};

/* ─────────────────── Output ─────────────────── */

static bool g_ascii = false;

/* Write UTF-8 text, replacing it with ASCII look-alikes when --ascii is set. */
static void ui_puts(const char *text) {
    if (!g_ascii) {
        fputs(text, stdout);
        return;
    }
    static const struct { const char *utf8; char ascii; } map[] = {
        {"═", '-'}, {"║", '|'}, {"│", '|'}, {"╔", '+'}, {"╗", '+'}, {"╚", '+'}, {"╝", '+'},
        {"╠", '+'}, {"╣", '+'}, {"█", '#'}, {"—", '-'}, {"…", '.'}, {"»", '>'}, {"→", '>'}
    };
    while (*text) {
        if ((unsigned char)*text < 0x80) {
            putchar(*text++);
            continue;
        }
        char ascii = ' '; /* icons */
        for (size_t i = 0; i < sizeof(map) / sizeof(map[0]); i++) {
            if (strncmp(text, map[i].utf8, strlen(map[i].utf8)) == 0) ascii = map[i].ascii;
        }
        putchar(ascii);
        do text++; while (((unsigned char)*text & 0xC0) == 0x80);
    }
}

static __attribute__((format(printf, 1, 2))) void ui_printf(const char *format, ...) {
    char text[2048];
    va_list args;
    va_start(args, format);
    vsnprintf(text, sizeof(text), format, args);
    va_end(args);
    ui_puts(text);
}

/* ─────────────────── Box drawing ─────────────────── */

typedef struct {
    bool utf8;
    const char *tl, *tr, *bl, *br, *hz, *vt, *lte, *rte, *tte, *bte, *crs;
} BoxChars;

static void box_init(BoxChars *b, bool utf8) {
    b->utf8 = utf8;
    if (utf8) {
        b->tl = "╔"; b->tr = "╗"; b->bl = "╚"; b->br = "╝";
        b->hz = "═"; b->vt = "║";
        b->lte = "╠"; b->rte = "╣"; b->tte = "╦"; b->bte = "╩"; b->crs = "╬";
    } else {
        b->tl = "+"; b->tr = "+"; b->bl = "+"; b->br = "+";
        b->hz = "-"; b->vt = "|";
        b->lte = "+"; b->rte = "+"; b->tte = "+"; b->bte = "+"; b->crs = "+";
    }
}

static __attribute__((unused)) void print_hline(const BoxChars *b, const char *left, const char *mid, int width) {
    ui_puts(left);
    for (int i = 0; i < width - 2; i++) ui_puts(b->hz);
    ui_puts(mid);
    putchar('\n');
}

static __attribute__((unused)) void draw_box_top(const BoxChars *b, int width) {
    ui_puts(b->tl);
    for (int i = 0; i < width - 2; i++) ui_puts(b->hz);
    ui_puts(b->tr);
    putchar('\n');
}

static __attribute__((unused)) void draw_box_bottom(const BoxChars *b, int width) {
    ui_puts(b->bl);
    for (int i = 0; i < width - 2; i++) ui_puts(b->hz);
    ui_puts(b->br);
    putchar('\n');
}

static __attribute__((unused)) void draw_box_mid_separator(const BoxChars *b, int width) {
    ui_puts(b->lte);
    for (int i = 0; i < width - 2; i++) ui_puts(b->hz);
    ui_puts(b->rte);
    putchar('\n');
}

/* Close a row at the last column, whatever the display width of its contents. */
static void end_row(int width) {
    ui_printf("\033[K" C_RESET C_BOLD C_CYAN "\033[%dG║\n", width);
}

/* Print a bar graph, returns how many columns the bar fills */
static int draw_bar(double value, double max_value, int bar_width, const char *color,
                    bool utf8, bool show_value, double scale_bps) {
    if (bar_width < 2) return 0;
    int filled = 0;
    if (max_value > 0.0 && value > 0.0) {
        filled = (int)(((double)value / max_value) * (double)bar_width);
        if (filled > bar_width) filled = bar_width;
    }

    ui_puts(color);
    if (utf8) {
        /* Use block elements for smooth bars: ▏▎▍▌▋▊▉█ */
        static const char *blocks[] = {" ", "▏", "▎", "▍", "▌", "▋", "▊", "▉", "█"};
        double exact = (max_value > 0) ? ((value / max_value) * (double)bar_width) : 0.0;
        int full_blocks = (int)exact;
        double frac = exact - (double)full_blocks;
        int sub_idx = (int)(frac * 8.0);
        if (full_blocks > bar_width) full_blocks = bar_width;

        for (int i = 0; i < full_blocks && i < bar_width; i++) {
            ui_puts("█");
        }
        if (full_blocks < bar_width && sub_idx > 0) {
            ui_puts(blocks[sub_idx]);
            full_blocks++;
        }
        for (int i = full_blocks; i < bar_width; i++) putchar(' ');
    } else {
        for (int i = 0; i < filled; i++) putchar('#');
        for (int i = filled; i < bar_width; i++) putchar(' ');
    }
    ui_puts(C_RESET);

    if (show_value) {
        char valstr[24];
        format_rate_human(scale_bps, valstr, sizeof(valstr));
        ui_printf(" %s", valstr);
    }
    return filled;
}

/* ─────────────────── Header ─────────────────── */

void ui_render_header(const AppContext *app, const SimulatorContext *sim,
                      const TerminalCaps *caps, UiView active_view) {
    (void)active_view;
    int W = caps->cols;

    ui_puts(BG_HEADER C_BOLD C_BRIGHT_CYAN);
    ui_printf("╔");
    for (int i = 0; i < W - 2; i++) ui_puts("═");
    ui_printf("╗\n");

    char mode_str[80];
    if (app->is_simulation) {
        const char *sc = sim_scenario_to_string(sim ? sim->scenario : SIM_SCENARIO_NORMAL);
        snprintf(mode_str, sizeof(mode_str), "⚡ SIMULATION » %s", sc);
    } else {
        snprintf(mode_str, sizeof(mode_str), "📡 LIVE MONITOR » %s",
                 app->active_interface[0] ? app->active_interface : "?");
    }

    /* Uptime */
    time_t now = time(NULL);
    long elapsed = (app->session_start > 0) ? (long)(now - app->session_start) : 0;
    char uptime[32];
    snprintf(uptime, sizeof(uptime), "⏱ %02ldh %02ldm %02lds",
             elapsed / 3600, (elapsed % 3600) / 60, elapsed % 60);

    /* Bandwidth snapshot */
    double bps = 0.0;
    pthread_mutex_lock((pthread_mutex_t *)&app->state_mutex);
    if (app->traffic_stats) bps = app->traffic_stats->current_bps;
    pthread_mutex_unlock((pthread_mutex_t *)&app->state_mutex);
    char bpsstr[24];
    format_rate_human(bps, bpsstr, sizeof(bpsstr));

    ui_printf("║ " C_BOLD C_BRIGHT_CYAN "WHOFi" C_WHITE " v" WHOFI_VERSION
           " — Who's Really on Your Network?  "
           C_GRAY "%-36s" C_CYAN " %s  " C_GREEN "%-16s" BG_HEADER "\033[K" C_BRIGHT_CYAN "\033[%dG║\n",
           mode_str, uptime, bpsstr, W);

    ui_puts(C_BRIGHT_CYAN);
    ui_printf("╚");
    for (int i = 0; i < W - 2; i++) ui_puts("═");
    ui_printf("╝\n" C_RESET);
}

/* ─────────────────── Menu Bar ─────────────────── */

void ui_render_menu_bar(const TerminalCaps *caps, UiView active_view,
                        bool is_sim, bool is_paused, const char *flash_msg) {
    (void)caps;
    static const struct { int id; const char *label; } items[] = {
        {1, "1-Overview"}, {2, "2-Devices"}, {3, "3-Traffic"},
        {4, "4-Alerts"},   {5, "5-Reports"}, {6, "6-Settings"}
    };
    int n_items = (int)(sizeof(items) / sizeof(items[0]));

    ui_puts(BG_BAR);
    for (int i = 0; i < n_items; i++) {
        if (items[i].id == (int)active_view) {
            ui_puts(BG_MENU_SEL C_BOLD C_WHITE);
            ui_printf(" [%s] ", items[i].label);
            ui_puts(C_RESET BG_BAR);
        } else {
            ui_printf(C_DIM C_GRAY " %s " C_RESET BG_BAR, items[i].label);
        }
        ui_puts("│");
    }

    if (is_sim) {
        ui_printf(is_paused ? C_YELLOW " [P]ause▶Resume " : C_GREEN " [P]ause ");
    }
    if (flash_msg && flash_msg[0]) {
        ui_printf(C_BRIGHT_CYAN " %s ", flash_msg);
    }
    ui_puts("   " C_GRAY "[Q]uit" C_RESET "\n");
}

/* ─────────────────── View 1: Overview ─────────────────── */

void ui_render_overview(const AppContext *app, const TerminalCaps *caps) {
    int W = caps->cols;
    bool utf8 = caps->supports_utf8;
    BoxChars box;
    box_init(&box, utf8);

    /* Snapshot */
    uint64_t total_pkts = 0, total_bytes = 0, dropped = 0, malformed = 0;
    uint64_t flows_total = 0;
    double cur_bps = 0, peak_bps = 0, avg_pkt = 0;
    uint64_t proto_pkts[PROTO_COUNT] = {0};
    size_t dev_count = 0, dev_active = 0;
    size_t alert_total = 0;
    uint64_t sev_counts[5] = {0};
    BandwidthSample hist[WHOFI_MAX_HISTORY_POINTS];
    size_t hist_n = 0;

    pthread_mutex_lock((pthread_mutex_t *)&app->state_mutex);
    if (app->traffic_stats) {
        TrafficStats *st = app->traffic_stats;
        total_pkts = st->total_packets;
        total_bytes = st->total_bytes;
        dropped = st->dropped_events;
        malformed = st->malformed_packets;
        cur_bps = st->current_bps;
        peak_bps = st->peak_bps;
        avg_pkt = st->avg_packet_size;
        memcpy(proto_pkts, st->proto_packets, sizeof(proto_pkts));
        hist_n = stats_get_history(st, hist, WHOFI_MAX_HISTORY_POINTS);
    }
    if (app->device_manager) {
        dev_count = app->device_manager->count;
        dev_active = device_manager_count_active(app->device_manager);
    }
    if (app->connection_tracker) {
        flows_total = app->connection_tracker->total_flows_created;
    }
    if (app->anomaly_engine) {
        alert_total = app->anomaly_engine->alert_count;
        memcpy(sev_counts, app->anomaly_engine->severity_counts, sizeof(sev_counts));
    }
    pthread_mutex_unlock((pthread_mutex_t *)&app->state_mutex);

    char total_str[24], peak_str[24], cur_str[24];
    format_bytes_human(total_bytes, total_str, sizeof(total_str));
    format_rate_human(peak_bps, peak_str, sizeof(peak_str));
    format_rate_human(cur_bps, cur_str, sizeof(cur_str));

    /* ── Stats summary row ── */
    int col_w = (W - 4) / 4;
    ui_puts(C_BOLD C_CYAN);
    ui_printf("╔");
    for (int i = 0; i < W - 2; i++) ui_puts("═");
    ui_printf("╗\n");

    ui_printf("║");
    ui_printf(C_WHITE "  📦 Packets  " C_BRIGHT_CYAN "%8llu" C_RESET C_BOLD C_CYAN "  ║",
           (unsigned long long)total_pkts);
    ui_printf(C_WHITE "  💾 Volume   " C_BRIGHT_CYAN "%8s" C_RESET C_BOLD C_CYAN "  ║",
           total_str);
    ui_printf(C_WHITE "  🌊 Cur Rate " C_BRIGHT_CYAN "%8s" C_RESET C_BOLD C_CYAN "  ║",
           cur_str);
    ui_printf(C_WHITE "  🚀 Peak     " C_BRIGHT_CYAN "%8s", peak_str);
    end_row(W);

    ui_puts(C_BOLD C_CYAN);
    ui_printf("╠");
    for (int i = 0; i < W - 2; i++) ui_puts("═");
    ui_printf("╣\n");

    ui_printf("║");
    ui_printf(C_WHITE "  🖥  Hosts(%s) " C_GREEN "%4zu active" C_GRAY "/%4zu seen" C_RESET C_BOLD C_CYAN "  ║",
           app->is_simulation ? "sim" : "obs", dev_active, dev_count);
    ui_printf(C_WHITE "  🔗 Flows    " C_BRIGHT_CYAN "%8llu" C_RESET C_BOLD C_CYAN "  ║",
           (unsigned long long)flows_total);
    ui_printf(C_WHITE "  ⚡ Dropped  " C_YELLOW "%8llu" C_RESET C_BOLD C_CYAN "  ║",
           (unsigned long long)dropped);
    ui_printf(C_WHITE "  💔 Malformed" C_RED "%8llu",
           (unsigned long long)malformed);
    end_row(W);

    ui_puts(C_BOLD C_CYAN);
    ui_printf("╠");
    for (int i = 0; i < W - 2; i++) ui_puts("═");
    ui_printf("╣\n");
    (void)col_w;

    /* ── Bandwidth sparkline ── */
    int spark_w = W - 6;
    if (spark_w > 100) spark_w = 100;
    if (hist_n > 0) {
        double max_bps = 1024.0;
        for (size_t i = 0; i < hist_n; i++) {
            if (hist[i].bytes_per_sec > max_bps) max_bps = hist[i].bytes_per_sec;
        }
        char scale_str[24];
        format_rate_human(max_bps, scale_str, sizeof(scale_str));

        ui_printf("║ " C_BOLD C_WHITE "Bandwidth History" C_RESET " (last %zu sec, peak=%s, avg pkt=%.0f B)",
               hist_n, scale_str, avg_pkt);
        end_row(W);
        ui_printf("║ ");

        /* Render as sparkline using 8-height blocks */
        static const char *spark_blocks[] = {" ","▁","▂","▃","▄","▅","▆","▇","█"};
        size_t start = (hist_n > (size_t)spark_w) ? (hist_n - (size_t)spark_w) : 0;
        for (size_t i = start; i < hist_n; i++) {
            double v = hist[i].bytes_per_sec;
            int lvl = (max_bps > 0) ? (int)((v / max_bps) * 8.0) : 0;
            if (lvl < 0) lvl = 0;
            if (lvl > 8) lvl = 8;
            if (lvl >= 6) ui_puts(C_RED);
            else if (lvl >= 4) ui_puts(C_YELLOW);
            else ui_puts(C_GREEN);
            ui_puts(utf8 ? spark_blocks[lvl] : (lvl > 0 ? "|" : "."));
        }
        end_row(W);
    } else {
        ui_printf("║ " C_DIM C_GRAY "(No bandwidth history yet — waiting for traffic data)");
        end_row(W);
    }

    ui_puts(C_BOLD C_CYAN);
    ui_printf("╠");
    for (int i = 0; i < W - 2; i++) ui_puts("═");
    ui_printf("╣\n");

    /* ── Protocol breakdown bars ── */
    ui_printf("║ " C_BOLD C_WHITE "Protocol Breakdown");
    end_row(W);
    int bar_w = W / 2 - 18;
    if (bar_w < 10) bar_w = 10;
    uint64_t max_proto_pkts = 1;
    for (int p = 1; p < PROTO_COUNT; p++) {
        if (proto_pkts[p] > max_proto_pkts) max_proto_pkts = proto_pkts[p];
    }

    int rendered = 0;
    for (int p = 1; p < PROTO_COUNT; p++) {
        if (proto_pkts[p] == 0) continue;
        if (rendered % 2 == 0) ui_puts("║ ");
        double ratio = (double)proto_pkts[p] / (double)max_proto_pkts;
        ui_printf(C_CYAN "%-6s" C_RESET, protocol_to_string((PacketProtocol)p));
        draw_bar(ratio, 1.0, bar_w, C_BLUE, utf8, false, 0.0);
        ui_printf(" " C_WHITE "%6llu", (unsigned long long)proto_pkts[p]);
        if (rendered % 2 == 1) {
            end_row(W);
        } else {
            ui_puts(C_RESET "   ");
        }
        rendered++;
    }
    if (rendered % 2 == 1) end_row(W);
    if (rendered == 0) {
        ui_printf("║   " C_DIM C_GRAY "(No protocol data yet)");
        end_row(W);
    }

    /* ── Alert counts strip ── */
    ui_puts(C_BOLD C_CYAN);
    ui_printf("╠");
    for (int i = 0; i < W - 2; i++) ui_puts("═");
    ui_printf("╣\n║ Anomaly Alerts: total=");
    ui_printf(C_WHITE "%zu" C_RESET C_BOLD C_CYAN "  ", alert_total);
    ui_printf(C_GRAY "INFO=" C_CYAN "%llu  ", (unsigned long long)sev_counts[ALERT_INFO]);
    ui_printf(C_CYAN "LOW=%llu  ", (unsigned long long)sev_counts[ALERT_LOW]);
    ui_printf(C_YELLOW "MED=%llu  ", (unsigned long long)sev_counts[ALERT_MEDIUM]);
    ui_printf(C_ORANGE "HIGH=%llu  ", (unsigned long long)sev_counts[ALERT_HIGH]);
    ui_printf(C_RED "CRIT=%llu" C_RESET C_BOLD C_CYAN, (unsigned long long)sev_counts[ALERT_CRITICAL]);
    end_row(W);

    ui_printf("╚");
    for (int i = 0; i < W - 2; i++) ui_puts("═");
    ui_printf("╝\n" C_RESET);
}

/* ─────────────────── View 2: Devices ─────────────────── */

void ui_render_devices(const AppContext *app, const TerminalCaps *caps) {
    int W = caps->cols;
    bool utf8 = caps->supports_utf8;
    BoxChars box;
    box_init(&box, utf8);
    (void)box;

    ObservedDevice devs[20];
    size_t dev_n = 0;
    uint64_t max_bytes = 1;

    pthread_mutex_lock((pthread_mutex_t *)&app->state_mutex);
    if (app->device_manager) {
        dev_n = device_manager_get_top(app->device_manager, devs, 20);
    }
    pthread_mutex_unlock((pthread_mutex_t *)&app->state_mutex);

    for (size_t i = 0; i < dev_n; i++) {
        if (devs[i].total_bytes > max_bytes) max_bytes = devs[i].total_bytes;
    }

    ui_puts(C_BOLD C_CYAN);
    ui_printf("╔");
    for (int i = 0; i < W - 2; i++) ui_puts("═");
    ui_printf("╗\n");
    ui_printf("║ " C_WHITE C_BOLD "OBSERVED HOSTS / IP ADDRESSES" C_GRAY
           "  (Defensive monitor — IPs only, no payloads, no credentials)"
           C_RESET C_BOLD C_CYAN);
    end_row(W);

    ui_printf("╠");
    for (int i = 0; i < W - 2; i++) ui_puts("═");
    ui_printf("╣\n");

    /* Column header */
    int bar_col = W - 90;
    if (bar_col < 10) bar_col = 10;
    ui_printf("║ " C_BOLD C_GRAY
           "%-18s %-17s %-6s %-8s %-9s %-9s %-8s %-6s   %s",
           "IP ADDRESS", "MAC / (-)", "STATUS", "PACKETS", "BYTES", "CONNS", "PROTO", "IP-V",
           "TRAFFIC SHARE");
    end_row(W);

    ui_printf("╠");
    for (int i = 0; i < W - 2; i++) ui_puts("═");
    ui_printf("╣\n");

    if (dev_n == 0) {
        ui_printf("║ " C_DIM C_GRAY "(No hosts observed yet)");
        end_row(W);
    }

    for (size_t i = 0; i < dev_n; i++) {
        const ObservedDevice *d = &devs[i];
        const char *st_color = (d->status == DEVICE_ACTIVE) ? C_GREEN
                             : (d->status == DEVICE_RECENTLY_SEEN) ? C_YELLOW
                             : C_GRAY;
        char bytes_str[16];
        format_bytes_human(d->total_bytes, bytes_str, sizeof(bytes_str));

        ui_printf("║ ");
        ui_printf("%-18s ", d->ip);
        ui_printf(C_GRAY "%-17s " C_RESET, d->has_mac ? d->mac : "-");
        ui_printf("%s%-6s%s ", st_color, device_status_to_string(d->status), C_RESET);
        ui_printf(C_WHITE "%-8llu " C_RESET, (unsigned long long)d->total_packets);
        ui_printf(C_CYAN "%-9s " C_RESET, bytes_str);
        ui_printf(C_BLUE "%-9u " C_RESET, d->observed_connections);
        ui_printf(C_MAGENTA "%-8s " C_RESET, protocol_to_string(d->top_protocol));
        ui_printf(C_GRAY "%-6d" C_RESET "   ", d->is_ipv6 ? 6 : 4);

        draw_bar((double)d->total_bytes, (double)max_bytes, bar_col,
                 (d->status == DEVICE_ACTIVE) ? C_GREEN : C_GRAY, utf8, false, 0.0);

        end_row(W);
    }

    ui_puts(C_BOLD C_CYAN);
    ui_printf("╚");
    for (int i = 0; i < W - 2; i++) ui_puts("═");
    ui_printf("╝\n" C_RESET);

    ui_puts(C_DIM C_GRAY
          "  ⚠ Disclaimer: These are observed IP addresses communicating on the monitored network interface.\n"
          "    They do NOT guarantee distinct physical devices (NAT, shared IPs, random MACs, VMs, etc.).\n"
          C_RESET);
}

/* ─────────────────── View 3: Traffic ─────────────────── */

void ui_render_traffic(const AppContext *app, const TerminalCaps *caps) {
    int W = caps->cols;
    bool utf8 = caps->supports_utf8;

    double cur_bps = 0, cur_in_bps = 0, cur_out_bps = 0, cur_pps = 0, peak_bps = 0;
    uint64_t total_in = 0, total_out = 0, total_unk = 0;
    uint64_t flows_active = 0, flows_total = 0;
    uint64_t proto_b[PROTO_COUNT] = {0};
    BandwidthSample hist[WHOFI_MAX_HISTORY_POINTS];
    size_t hist_n = 0;

    pthread_mutex_lock((pthread_mutex_t *)&app->state_mutex);
    if (app->traffic_stats) {
        TrafficStats *st = app->traffic_stats;
        cur_bps = st->current_bps;
        cur_in_bps = st->current_in_bps;
        cur_out_bps = st->current_out_bps;
        cur_pps = st->current_pps;
        peak_bps = st->peak_bps;
        total_in = st->bytes_inbound;
        total_out = st->bytes_outbound;
        total_unk = st->bytes_unknown_dir;
        memcpy(proto_b, st->proto_bytes, sizeof(proto_b));
        hist_n = stats_get_history(st, hist, WHOFI_MAX_HISTORY_POINTS);
    }
    if (app->connection_tracker) {
        flows_active = app->connection_tracker->active_count;
        flows_total  = app->connection_tracker->total_flows_created;
    }
    pthread_mutex_unlock((pthread_mutex_t *)&app->state_mutex);

    ui_puts(C_BOLD C_CYAN);
    ui_printf("╔");
    for (int i = 0; i < W - 2; i++) ui_puts("═");
    ui_printf("╗\n║ " C_WHITE C_BOLD "TRAFFIC ANALYSIS" C_RESET C_BOLD C_CYAN);
    end_row(W);
    ui_printf("╠");
    for (int i = 0; i < W - 2; i++) ui_puts("═");
    ui_printf("╣\n");

    char in_s[20], out_s[20], unk_s[20], cur_s[20], peak_s[20], pps_s[12];
    format_bytes_human(total_in, in_s, sizeof(in_s));
    format_bytes_human(total_out, out_s, sizeof(out_s));
    format_bytes_human(total_unk, unk_s, sizeof(unk_s));
    format_rate_human(cur_bps, cur_s, sizeof(cur_s));
    format_rate_human(peak_bps, peak_s, sizeof(peak_s));
    snprintf(pps_s, sizeof(pps_s), "%.0f pkt/s", cur_pps);

    int bar_w = W - 44;
    if (bar_w < 12) bar_w = 12;
    ui_printf("║ " C_GREEN "▼ INBOUND " C_RESET);
    draw_bar(cur_in_bps, fmax(cur_bps, 1.0), bar_w, C_GREEN, utf8, true, cur_in_bps);
    ui_printf("   " C_WHITE "Total: %s", in_s);
    end_row(W);

    ui_printf("║ " C_BLUE  "▲ OUTBOUND" C_RESET " ");
    draw_bar(cur_out_bps, fmax(cur_bps, 1.0), bar_w, C_BLUE, utf8, true, cur_out_bps);
    ui_printf("   " C_WHITE "Total: %s", out_s);
    end_row(W);

    ui_printf("║ " C_GRAY  "⟺ OBSERVED" C_RESET " ");
    draw_bar(cur_bps, fmax(peak_bps, 1.0), bar_w, C_CYAN, utf8, true, cur_bps);
    ui_printf("   " C_YELLOW "Peak: %s  " C_CYAN "%s", peak_s, pps_s);
    end_row(W);

    ui_puts(C_BOLD C_CYAN "╠");
    for (int i = 0; i < W - 2; i++) ui_puts("═");
    ui_printf("╣\n║ " C_WHITE C_BOLD "Live Bandwidth Graph (1-sec buckets)");
    end_row(W);

    if (hist_n > 0) {
        int gw = W - 16;
        if (gw > (int)hist_n) gw = (int)hist_n;
        double max_bps = 1024.0;
        for (size_t i = 0; i < hist_n; i++) if (hist[i].bytes_per_sec > max_bps) max_bps = hist[i].bytes_per_sec;

        int graph_rows = 6;
        double row_bps = max_bps / (double)graph_rows;
        size_t start = (hist_n > (size_t)gw) ? hist_n - (size_t)gw : 0;

        for (int row = graph_rows; row >= 1; row--) {
            double thresh = (double)row * row_bps;
            char label[12];
            format_rate_human(thresh, label, sizeof(label));
            ui_printf("║ " C_GRAY "%11s " C_RESET, label);
            for (size_t i = start; i < hist_n; i++) {
                double v = hist[i].bytes_per_sec;
                double ratio = v / max_bps;
                double col_ratio = (double)(row - 1) / (double)graph_rows;
                if (ratio >= col_ratio + (1.0 / (double)graph_rows)) {
                    ui_puts(ratio > 0.75 ? C_RED : ratio > 0.5 ? C_ORANGE : C_GREEN);
                    ui_puts(utf8 ? "█" : "#");
                } else if (ratio >= col_ratio) {
                    ui_puts(C_YELLOW);
                    ui_puts(utf8 ? "▄" : "+");
                } else {
                    putchar(' ');
                }
                ui_puts(C_RESET);
            }
            end_row(W);
        }
        ui_printf("║ " C_GRAY "            ");
        for (size_t i = start; i < hist_n; i++) putchar('-');
        end_row(W);
    }

    ui_printf("╠");
    for (int i = 0; i < W - 2; i++) ui_puts("═");
    ui_printf("╣\n║ " C_WHITE "Active Flows: " C_BRIGHT_CYAN "%llu  "
           C_WHITE "Total Flows Seen: " C_BRIGHT_CYAN "%llu  "
           C_WHITE "Unknown Dir: " C_GRAY "%s" C_RESET C_BOLD C_CYAN,
           (unsigned long long)flows_active,
           (unsigned long long)flows_total,
           unk_s);
    end_row(W);
    ui_printf("╚");
    for (int i = 0; i < W - 2; i++) ui_puts("═");
    ui_printf("╝\n" C_RESET);
}

/* ─────────────────── View 4: Alerts ─────────────────── */

void ui_render_alerts(const AppContext *app, const TerminalCaps *caps) {
    int W = caps->cols;

    AnomalyAlert alerts[30];
    size_t alert_n = 0;
    uint64_t sev_counts[5] = {0};
    uint64_t suppressed = 0;

    pthread_mutex_lock((pthread_mutex_t *)&app->state_mutex);
    if (app->anomaly_engine) {
        alert_n = anomaly_engine_get_recent(app->anomaly_engine, alerts, 30);
        memcpy(sev_counts, app->anomaly_engine->severity_counts, sizeof(sev_counts));
        suppressed = app->anomaly_engine->total_suppressed;
    }
    pthread_mutex_unlock((pthread_mutex_t *)&app->state_mutex);

    ui_puts(C_BOLD C_CYAN);
    ui_printf("╔");
    for (int i = 0; i < W - 2; i++) ui_puts("═");
    ui_printf("╗\n║ " C_WHITE C_BOLD "ANOMALY ALERTS" C_RESET C_BOLD C_CYAN);

    ui_printf("   " C_GRAY "INFO:%llu" C_RESET C_BOLD C_CYAN
           "  " C_CYAN  "LOW:%llu"
           "  " C_YELLOW "MED:%llu"
           "  " C_ORANGE "HIGH:%llu"
           "  " C_RED    "CRIT:%llu"
           "  " C_GRAY   "[suppressed:%llu]" C_RESET C_BOLD C_CYAN,
           (unsigned long long)sev_counts[0],
           (unsigned long long)sev_counts[1],
           (unsigned long long)sev_counts[2],
           (unsigned long long)sev_counts[3],
           (unsigned long long)sev_counts[4],
           (unsigned long long)suppressed);
    end_row(W);

    ui_printf("╠");
    for (int i = 0; i < W - 2; i++) ui_puts("═");
    ui_printf("╣\n");

    ui_printf("║ " C_BOLD C_GRAY
           "%-4s %-8s %-24s %-18s %-16s %s",
           "#ID", "SEV", "CATEGORY", "SRC IP", "DST IP", "DESCRIPTION (truncated)");
    end_row(W);
    ui_printf("╠");
    for (int i = 0; i < W - 2; i++) ui_puts("═");
    ui_printf("╣\n");

    if (alert_n == 0) {
        ui_printf("║ " C_GREEN "✔ No anomalies detected during this session. Keep watching!" C_RESET C_BOLD C_CYAN);
        end_row(W);
    }

    int desc_w = W - 78;
    if (desc_w < 20) desc_w = 20;

    for (size_t i = 0; i < alert_n; i++) {
        const AnomalyAlert *a = &alerts[i];
        const char *sev_col = SEV_COLOR[a->severity];
        const char *sev_bg  = SEV_BG[a->severity];

        /* Truncate description to fit */
        char desc_trunc[256];
        if (strlen(a->description) > (size_t)desc_w) {
            snprintf(desc_trunc, sizeof(desc_trunc), "%.*s…", desc_w - 1, a->description);
        } else {
            snprintf(desc_trunc, sizeof(desc_trunc), "%s", a->description);
        }

        char ts_str[20];
        struct tm tm_local;
        time_t ts = a->timestamp;
        if (ts > 0) {
            localtime_r(&ts, &tm_local);
            strftime(ts_str, sizeof(ts_str), "%H:%M:%S", &tm_local);
        } else {
            snprintf(ts_str, sizeof(ts_str), "-");
        }

        ui_printf("║%s", sev_bg);
        ui_printf(" " C_BOLD "%-4d" C_RESET "%s ", a->id, sev_bg);
        ui_printf("%s%-8s" C_RESET "%s ", sev_col, alert_severity_to_string(a->severity), sev_bg);
        ui_printf(C_BOLD "%-24s" C_RESET "%s ", a->category, sev_bg);
        ui_printf("%-18s ", a->source_ip[0] ? a->source_ip : "-");
        ui_printf("%-16s ", a->destination_ip[0] ? a->destination_ip : "-");
        ui_printf("%s%s", sev_col, desc_trunc);
        end_row(W);
    }

    ui_printf("╚");
    for (int i = 0; i < W - 2; i++) ui_puts("═");
    ui_printf("╝\n" C_RESET);
}

/* ─────────────────── View 5: Reports ─────────────────── */

void ui_render_reports(const AppContext *app, const TerminalCaps *caps) {
    int W = caps->cols;
    ui_puts(C_BOLD C_CYAN);
    ui_printf("╔");
    for (int i = 0; i < W - 2; i++) ui_puts("═");
    ui_printf("╗\n║ " C_WHITE C_BOLD "REPORTS & EXPORTS" C_RESET C_BOLD C_CYAN);
    end_row(W);
    ui_printf("╠");
    for (int i = 0; i < W - 2; i++) ui_puts("═");
    ui_printf("╣\n");

    ui_printf("║  " C_YELLOW "JSONL Log " C_RESET ": %s",
           app->jsonl_path[0] ? app->jsonl_path : (app->config.enable_jsonl_log ? "(unavailable)" : "(disabled)"));
    end_row(W);
    ui_printf("║  " C_YELLOW "CSV Export" C_RESET ": %s",
           app->csv_path[0] ? app->csv_path : "(not generated yet — press E)");
    end_row(W);
    ui_printf("║  " C_YELLOW "Report    " C_RESET ": %s",
           app->report_path[0] ? app->report_path : "(not generated yet — press R)");
    end_row(W);
    ui_printf("║");
    end_row(W);
    ui_printf("║  " C_GRAY "During a session, press:");
    end_row(W);
    ui_printf("║   " C_CYAN "[E]" C_RESET " — Export current session data to CSV");
    end_row(W);
    ui_printf("║   " C_CYAN "[R]" C_RESET " — Write full session summary report");
    end_row(W);
    ui_printf("║   " C_CYAN "[Q]" C_RESET " — Quit and finalize session");
    end_row(W);

    ui_printf("╚");
    for (int i = 0; i < W - 2; i++) ui_puts("═");
    ui_printf("╝\n" C_RESET);
}

/* ─────────────────── View 6: Settings ─────────────────── */

void ui_render_settings(const AppContext *app, const TerminalCaps *caps) {
    int W = caps->cols;
    ui_puts(C_BOLD C_CYAN);
    ui_printf("╔");
    for (int i = 0; i < W - 2; i++) ui_puts("═");
    ui_printf("╗\n║ " C_WHITE C_BOLD "ACTIVE CONFIGURATION" C_RESET C_BOLD C_CYAN);
    end_row(W);
    ui_printf("╠");
    for (int i = 0; i < W - 2; i++) ui_puts("═");
    ui_printf("╣\n");

    const AppConfig *cfg = &app->config;
    ui_printf("║  " C_CYAN "Ring Buffer:         " C_WHITE "%zu events", cfg->ring_buffer_capacity);
    end_row(W);
    ui_printf("║  " C_CYAN "Rolling Window:      " C_WHITE "%d seconds", cfg->rolling_window_seconds);
    end_row(W);
    ui_printf("║  " C_CYAN "Flow Timeout:        " C_WHITE "%d seconds", cfg->flow_timeout_seconds);
    end_row(W);
    ui_printf("║  " C_CYAN "Alert Cooldown:      " C_WHITE "%d seconds", cfg->alert_cooldown_seconds);
    end_row(W);
    ui_printf("║  " C_CYAN "BW Detector:         " C_WHITE "%s  z=%.1f  mult=%.1fx  floor=%.0f B/s",
           cfg->enable_bandwidth_detector ? C_GREEN "ON" : C_RED "OFF",
           cfg->bandwidth_z_threshold, cfg->bandwidth_multiplier, cfg->bandwidth_min_bps_floor);
    end_row(W);
    ui_printf("║  " C_CYAN "Conn Detector:       " C_WHITE "%s  max=%.0f/s  min=%d flows",
           cfg->enable_connection_detector ? C_GREEN "ON" : C_RED "OFF",
           cfg->connection_burst_max_flows_per_sec, cfg->connection_burst_min_flows);
    end_row(W);
    ui_printf("║  " C_CYAN "Endpoint Detector:   " C_WHITE "%s  uniq_thresh=%d  risk_thresh=%.1f",
           cfg->enable_endpoint_detector ? C_GREEN "ON" : C_RED "OFF",
           cfg->unusual_dest_unique_threshold, cfg->unusual_dest_risk_threshold);
    end_row(W);
    ui_printf("║  " C_CYAN "Port Detector:       " C_WHITE "%s  pkt_thresh=%d",
           cfg->enable_protocol_detector ? C_GREEN "ON" : C_RED "OFF",
           cfg->unusual_port_packet_threshold);
    end_row(W);
    ui_printf("║  " C_CYAN "Watched Ports:       " C_WHITE);
    for (size_t i = 0; i < cfg->watched_ports_count; i++) {
        ui_printf("%u%s", cfg->watched_ports[i], (i + 1 < cfg->watched_ports_count) ? ", " : "");
    }
    end_row(W);
    ui_printf("║  " C_CYAN "Output Dir:          " C_WHITE "%s", cfg->output_dir);
    end_row(W);
    ui_printf("║  " C_CYAN "JSONL Logging:       " C_WHITE "%s",
           cfg->enable_jsonl_log ? C_GREEN "ENABLED" : C_RED "DISABLED");
    end_row(W);

    ui_printf("╚");
    for (int i = 0; i < W - 2; i++) ui_puts("═");
    ui_printf("╝\n" C_RESET);
}

/* ─────────────────── Non-interactive loop ─────────────────── */

void ui_run_non_interactive(AppContext *app, SimulatorContext *sim) {
    if (!app) return;
    time_t last_print = 0;
    while (!app_should_stop(app)) {
        time_t now = time(NULL);
        if (now != last_print) {
            last_print = now;
            long elapsed = (app->session_start > 0) ? (long)(now - app->session_start) : 0;
            uint64_t total_pkts = 0;
            double cur_bps = 0.0;
            size_t dev_count = 0;
            size_t alert_n = 0;

            pthread_mutex_lock(&app->state_mutex);
            if (app->traffic_stats) {
                total_pkts = app->traffic_stats->total_packets;
                cur_bps    = app->traffic_stats->current_bps;
            }
            if (app->device_manager) dev_count = app->device_manager->count;
            if (app->anomaly_engine) alert_n   = app->anomaly_engine->alert_count;
            pthread_mutex_unlock(&app->state_mutex);

            char bpsstr[20];
            format_rate_human(cur_bps, bpsstr, sizeof(bpsstr));

            printf("[WHOFi %02lds] pkts=%llu  bw=%s  hosts=%zu  alerts=%zu\n",
                   elapsed,
                   (unsigned long long)total_pkts,
                   bpsstr,
                   dev_count,
                   alert_n);
            fflush(stdout);
        }
        struct timespec ts = {0, 100000000L};
        nanosleep(&ts, NULL);
        (void)sim;
    }
}

/* ─────────────────── Interactive TUI ─────────────────── */

static struct termios g_orig_term;
static bool g_raw_mode = false;

static void restore_terminal(void) {
    if (g_raw_mode) {
        int rc;
        do {
            rc = tcsetattr(STDIN_FILENO, TCSAFLUSH, &g_orig_term);
        } while (rc != 0 && errno == EINTR);
        g_raw_mode = rc != 0;
        tc_show_cursor();
        fputs("\033[?7h" C_RESET, stdout);
        fflush(stdout);
    }
}

static bool enter_raw_mode(void) {
    if (g_raw_mode) return true;
    if (tcgetattr(STDIN_FILENO, &g_orig_term) != 0) return false;

    struct termios raw = g_orig_term;
    cfmakeraw(&raw);
    raw.c_oflag |= OPOST; /* the views end lines with "\n" and need CR added */
    raw.c_cc[VMIN] = 0;
    raw.c_cc[VTIME] = 0;
    if (atexit(restore_terminal) != 0 || tcsetattr(STDIN_FILENO, TCSANOW, &raw) != 0) {
        return false;
    }
    g_raw_mode = true;
    tc_hide_cursor();
    fputs("\033[?7l", stdout); /* clip long rows instead of wrapping them */
    return true;
}

static int read_key_nonblock(void) {
    struct pollfd pfd = {.fd = STDIN_FILENO, .events = POLLIN};
    if (poll(&pfd, 1, 0) <= 0) return -1;
    unsigned char c;
    ssize_t n = read(STDIN_FILENO, &c, 1);
    if (n <= 0) return -1;
    return (int)c;
}

static void refresh_term_size(TerminalCaps *caps) {
    struct winsize ws;
    memset(&ws, 0, sizeof(ws));
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_col > 0 && ws.ws_row > 0) {
        caps->cols = (int)ws.ws_col;
        caps->rows = (int)ws.ws_row;
    }
}

void ui_run_interactive(AppContext *app, SimulatorContext *sim, const TerminalCaps *caps_in) {
    if (!app || !caps_in) return;

    TerminalCaps caps = *caps_in;
    g_ascii = !caps.supports_utf8;

    if (!caps.is_tty || !caps.supports_ansi || !enter_raw_mode()) {
        ui_run_non_interactive(app, sim);
        return;
    }

    UiView view = UI_VIEW_OVERVIEW;
    char flash_msg[80] = {0};
    time_t flash_until = 0;
    int render_ticks = 0;
    bool paused = false;

    while (!app_should_stop(app)) {
        /* Drain remaining input after session end */
        int ch = read_key_nonblock();
        if (ch >= 0) {
            ch = tolower(ch);
            switch (ch) {
                case '1': view = UI_VIEW_OVERVIEW;  break;
                case '2': view = UI_VIEW_DEVICES;   break;
                case '3': view = UI_VIEW_TRAFFIC;   break;
                case '4': view = UI_VIEW_ALERTS;    break;
                case '5': view = UI_VIEW_REPORTS;   break;
                case '6': view = UI_VIEW_SETTINGS;  break;
                case 'q': case 3:  /* Ctrl-C */
                    app_request_stop(app);
                    break;
                case 'p':
                    if (sim) {
                        paused = !paused;
                        if (paused) simulator_pause(sim);
                        else        simulator_resume(sim);
                        snprintf(flash_msg, sizeof(flash_msg),
                                 paused ? "⏸ Simulation paused" : "▶ Simulation resumed");
                        flash_until = time(NULL) + 2;
                    }
                    break;
                case 'e': {
                    /* Export CSV immediately */
                    char csv_p[WHOFI_PATH_MAX];
                    snprintf(csv_p, sizeof(csv_p), "%s/whofi_export_%ld.csv",
                             app->config.output_dir, (long)time(NULL));
                    char errbuf[256] = {0};
                    int rc = report_export_csv(app, csv_p, errbuf, sizeof(errbuf));
                    if (rc == 0) {
                        snprintf(app->csv_path, sizeof(app->csv_path), "%s", csv_p);
                        snprintf(flash_msg, sizeof(flash_msg), "✔ CSV → %s", csv_p);
                    } else {
                        snprintf(flash_msg, sizeof(flash_msg), "✗ CSV failed: %s", errbuf);
                    }
                    flash_until = time(NULL) + 4;
                    break;
                }
                case 'r': {
                    char rep_p[WHOFI_PATH_MAX];
                    snprintf(rep_p, sizeof(rep_p), "%s/whofi_report_%ld.txt",
                             app->config.output_dir, (long)time(NULL));
                    char errbuf[256] = {0};
                    int rc = report_write_summary(app, rep_p, errbuf, sizeof(errbuf));
                    if (rc == 0) {
                        snprintf(app->report_path, sizeof(app->report_path), "%s", rep_p);
                        snprintf(flash_msg, sizeof(flash_msg), "✔ Report → %s", rep_p);
                    } else {
                        snprintf(flash_msg, sizeof(flash_msg), "✗ Report failed: %s", errbuf);
                    }
                    flash_until = time(NULL) + 4;
                    break;
                }
                default: break;
            }
        }

        /* Only re-render at ~4 FPS to avoid flicker */
        if (render_ticks++ % 4 == 0) {
            refresh_term_size(&caps);
            tc_clear_screen();
            tc_move(1, 1);

            /* Clear flash after timeout */
            if (flash_until > 0 && time(NULL) > flash_until) {
                flash_msg[0] = '\0';
                flash_until  = 0;
            }

            ui_render_header(app, sim, &caps, view);
            ui_render_menu_bar(&caps, view, app->is_simulation, paused,
                               flash_msg[0] ? flash_msg : NULL);
            putchar('\n');

            switch (view) {
                case UI_VIEW_OVERVIEW:  ui_render_overview(app, &caps);    break;
                case UI_VIEW_DEVICES:   ui_render_devices(app, &caps);    break;
                case UI_VIEW_TRAFFIC:   ui_render_traffic(app, &caps);    break;
                case UI_VIEW_ALERTS:    ui_render_alerts(app, &caps);     break;
                case UI_VIEW_REPORTS:   ui_render_reports(app, &caps);    break;
                case UI_VIEW_SETTINGS:  ui_render_settings(app, &caps);   break;
                default: break;
            }

            /* Bottom bar */
            ui_puts(C_DIM C_GRAY);
            int W = caps.cols;
            if (W > 60) {
                long elapsed = (app->session_start > 0) ? (long)(time(NULL) - app->session_start) : 0;
                ui_printf("  WHOFi v" WHOFI_VERSION " │ Elapsed: %02ldh%02ldm%02lds │ [1-6] views │ [E]xport CSV │ [R]eport │ [Q]uit",
                       elapsed / 3600, (elapsed % 3600) / 60, elapsed % 60);
            }
            ui_puts(C_RESET);
            fflush(stdout);
        }

        struct timespec ts = {0, 25000000L}; /* 25ms → up to 40 FPS poll, 4 FPS actual render */
        nanosleep(&ts, NULL);
    }

    restore_terminal();
    tc_clear_screen();
}
