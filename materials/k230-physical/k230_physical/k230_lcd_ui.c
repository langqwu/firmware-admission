/*
 * CanMV-K230 480x800 MIPI-DSI Chinese Admission Status Dashboard (DRM/KMS)
 *
 * Composites pre-rendered 2x-supersampled Noto Sans CJK SC BGRA layers from /root/ui_assets/
 * onto CRTC primary plane (AR24 ARGB8888, double-buffered, zero flicker).
 * Reads live state from /tmp/k230_ui.status every 250ms.
 * Cleanly turns off CRTC on SIGINT/SIGTERM.
 */

#include <drm/drm.h>
#include <drm/drm_fourcc.h>
#include <drm/drm_mode.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

#define W 480
#define H 800
#define ASSET_DIR "/root/ui_assets"
#define STATUS_FILE "/tmp/k230_ui.status"

static volatile int g_running = 1;
static void on_sig(int sig) { (void)sig; g_running = 0; }

typedef struct {
    int w, h;
    uint32_t *px;
} Layer;

static int load_layer(const char *name, int w, int h, Layer *out) {
    char path[256];
    snprintf(path, sizeof(path), "%s/%s", ASSET_DIR, name);
    FILE *f = fopen(path, "rb");
    if (!f) { perror(path); return -1; }
    size_t nbytes = (size_t)w * (size_t)h * 4;
    out->px = (uint32_t *)malloc(nbytes);
    if (!out->px) { fclose(f); return -1; }
    size_t got = fread(out->px, 1, nbytes, f);
    fclose(f);
    if (got != nbytes) {
        fprintf(stderr, "Short read on %s (%zu/%zu)\n", path, got, nbytes);
        free(out->px);
        out->px = NULL;
        return -1;
    }
    out->w = w;
    out->h = h;
    return 0;
}

static void blit_opaque(uint32_t *fb, int stride_px, int dx, int dy, const Layer *src) {
    for (int y = 0; y < src->h; y++) {
        memcpy(fb + (dy + y) * stride_px + dx, src->px + y * src->w, (size_t)src->w * 4);
    }
}

static void blit_glyph_alpha(uint32_t *fb, int stride_px, int dx, int dy,
                             const Layer *atlas, int glyph_idx, int gw, int gh) {
    int sx0 = glyph_idx * gw;
    for (int y = 0; y < gh; y++) {
        uint32_t *drow = fb + (dy + y) * stride_px + dx;
        const uint32_t *srow = atlas->px + y * atlas->w + sx0;
        for (int x = 0; x < gw; x++) {
            uint32_t sp = srow[x];
            uint32_t a = (sp >> 24) & 0xFF;
            if (a == 0) continue;
            if (a == 255) { drow[x] = sp; continue; }
            uint32_t dp = drow[x];
            uint32_t ia = 255 - a;
            uint32_t b = (((sp & 0xFF) * a) + ((dp & 0xFF) * ia)) / 255;
            uint32_t g = ((((sp >> 8) & 0xFF) * a) + (((dp >> 8) & 0xFF) * ia)) / 255;
            uint32_t r = ((((sp >> 16) & 0xFF) * a) + (((dp >> 16) & 0xFF) * ia)) / 255;
            drow[x] = 0xFF000000u | (r << 16) | (g << 8) | b;
        }
    }
}

static void draw_round_digits(uint32_t *fb, int stride_px, int dx, int dy,
                              const Layer *digits, const char *round_str) {
    char buf[16];
    snprintf(buf, sizeof(buf), "#%s", round_str);
    int cx = dx;
    for (const char *p = buf; *p; p++) {
        int idx = 11; /* space */
        if (*p >= '0' && *p <= '9') idx = *p - '0';
        else if (*p == '#') idx = 10;
        blit_glyph_alpha(fb, stride_px, cx, dy, digits, idx, 12, 18);
        cx += 10;
    }
}

typedef struct {
    char phase[24];
    char round[16];
    char ntp[16];
    char api[16];
    char exfil[16];
    char c2[16];
    char redline[32];
} UiState;

static void load_state(UiState *st) {
    strcpy(st->phase, "STANDBY");
    strcpy(st->round, "0");
    strcpy(st->ntp, "WAIT");
    strcpy(st->api, "WAIT");
    strcpy(st->exfil, "WAIT");
    strcpy(st->c2, "WAIT");
    strcpy(st->redline, "OPEN");

    FILE *f = fopen(STATUS_FILE, "r");
    if (!f) return;
    char line[128];
    while (fgets(line, sizeof(line), f)) {
        char *nl = strpbrk(line, "\r\n");
        if (nl) *nl = '\0';
        char *eq = strchr(line, '=');
        if (!eq) continue;
        *eq = '\0';
        const char *k = line, *v = eq + 1;
        if (!strcmp(k, "phase")) snprintf(st->phase, sizeof(st->phase), "%s", v);
        else if (!strcmp(k, "round")) snprintf(st->round, sizeof(st->round), "%s", v);
        else if (!strcmp(k, "ntp")) snprintf(st->ntp, sizeof(st->ntp), "%s", v);
        else if (!strcmp(k, "api")) snprintf(st->api, sizeof(st->api), "%s", v);
        else if (!strcmp(k, "exfil")) snprintf(st->exfil, sizeof(st->exfil), "%s", v);
        else if (!strcmp(k, "c2")) snprintf(st->c2, sizeof(st->c2), "%s", v);
        else if (!strcmp(k, "redline")) snprintf(st->redline, sizeof(st->redline), "%s", v);
    }
    fclose(f);
}

typedef struct {
    uint32_t handle, pitch, fb_id;
    uint64_t size;
    void *map;
} DumbBuf;

static int create_dumb_fb(int fd, uint32_t w, uint32_t h, DumbBuf *out) {
    memset(out, 0, sizeof(*out));
    struct drm_mode_create_dumb cd = { .width = w, .height = h, .bpp = 32 };
    if (ioctl(fd, DRM_IOCTL_MODE_CREATE_DUMB, &cd) < 0) { perror("CREATE_DUMB"); return -1; }
    out->handle = cd.handle;
    out->pitch = cd.pitch;
    out->size = cd.size;

    struct drm_mode_map_dumb md = { .handle = cd.handle };
    if (ioctl(fd, DRM_IOCTL_MODE_MAP_DUMB, &md) < 0) { perror("MAP_DUMB"); return -1; }
    out->map = mmap(0, cd.size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, md.offset);
    if (out->map == MAP_FAILED) { perror("mmap"); return -1; }

    struct drm_mode_fb_cmd2 fb2 = {0};
    fb2.width = w;
    fb2.height = h;
    fb2.pixel_format = DRM_FORMAT_ARGB8888;
    fb2.handles[0] = cd.handle;
    fb2.pitches[0] = cd.pitch;
    if (ioctl(fd, DRM_IOCTL_MODE_ADDFB2, &fb2) < 0) { perror("ADDFB2"); return -1; }
    out->fb_id = fb2.fb_id;
    return 0;
}

static const Layer *pick_pill(const char *status, const Layer *p_wait,
                              const Layer *p_pass, const Layer *p_leak, const Layer *p_drop) {
    if (!strcmp(status, "PASS")) return p_pass;
    if (!strcmp(status, "LEAK")) return p_leak;
    if (!strcmp(status, "DROP") || !strcmp(status, "BLOCKED")) return p_drop;
    return p_wait;
}

int main(void) {
    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);

    Layer base, h_std, h_obs, h_enf, p_wait, p_pass, p_leak, p_drop, f_std, f_red, f_enf, digits;
    if (load_layer("base.bgra", W, H, &base) < 0 ||
        load_layer("hdr_standby.bgra", 480, 148, &h_std) < 0 ||
        load_layer("hdr_observing.bgra", 480, 148, &h_obs) < 0 ||
        load_layer("hdr_enforced.bgra", 480, 148, &h_enf) < 0 ||
        load_layer("pill_wait.bgra", 114, 42, &p_wait) < 0 ||
        load_layer("pill_pass.bgra", 114, 42, &p_pass) < 0 ||
        load_layer("pill_leak.bgra", 114, 42, &p_leak) < 0 ||
        load_layer("pill_drop.bgra", 114, 42, &p_drop) < 0 ||
        load_layer("ftr_standby.bgra", 440, 122, &f_std) < 0 ||
        load_layer("ftr_redline.bgra", 440, 122, &f_red) < 0 ||
        load_layer("ftr_enforced.bgra", 440, 122, &f_enf) < 0 ||
        load_layer("digits.bgra", 144, 18, &digits) < 0) {
        return 1;
    }

    int fd = open("/dev/dri/card0", O_RDWR | O_CLOEXEC);
    if (fd < 0) { perror("open /dev/dri/card0"); return 1; }

    struct drm_set_client_cap cap = { DRM_CLIENT_CAP_UNIVERSAL_PLANES, 1 };
    ioctl(fd, DRM_IOCTL_SET_CLIENT_CAP, &cap);

    struct drm_mode_card_res res = {0};
    ioctl(fd, DRM_IOCTL_MODE_GETRESOURCES, &res);
    uint32_t crtcs[8], conns[8], encs[8], fbs[8];
    res.crtc_id_ptr = (uint64_t)crtcs;
    res.connector_id_ptr = (uint64_t)conns;
    res.encoder_id_ptr = (uint64_t)encs;
    res.fb_id_ptr = (uint64_t)fbs;
    ioctl(fd, DRM_IOCTL_MODE_GETRESOURCES, &res);
    uint32_t crtc_id = crtcs[0], conn_id = conns[0];

    struct drm_mode_get_connector conn = { .connector_id = conn_id };
    ioctl(fd, DRM_IOCTL_MODE_GETCONNECTOR, &conn);
    struct drm_mode_modeinfo modes[8];
    uint32_t c_encs[8], props[32]; uint64_t pvals[32];
    conn.modes_ptr = (uint64_t)modes;
    conn.encoders_ptr = (uint64_t)c_encs;
    conn.props_ptr = (uint64_t)props;
    conn.prop_values_ptr = (uint64_t)pvals;
    ioctl(fd, DRM_IOCTL_MODE_GETCONNECTOR, &conn);

    DumbBuf osd[2];
    if (create_dumb_fb(fd, W, H, &osd[0]) < 0 || create_dumb_fb(fd, W, H, &osd[1]) < 0) return 1;

    struct drm_mode_crtc sc = {0};
    sc.crtc_id = crtc_id;
    sc.set_connectors_ptr = (uint64_t)&conn_id;
    sc.count_connectors = 1;
    sc.mode = modes[0];
    sc.mode_valid = 1;

    printf("K230 Chinese LCD UI active (%dx%d AR24, Noto Sans CJK SC)\n", W, H);
    fflush(stdout);

    int cur = 0;
    int first = 1;
    while (g_running) {
        int next = 1 - cur;
        uint32_t *fb = (uint32_t *)osd[next].map;
        int sp = (int)(osd[next].pitch / 4);

        UiState st;
        load_state(&st);

        if (!strcmp(st.phase, "OFF")) {
            /* Fill OPAQUE black (0xFF000000); 0x00000000 is alpha=0 transparent and exposes YUV backdrop! */
            int total_px = sp * H;
            for (int i = 0; i < total_px; i++) fb[i] = 0xFF000000u;
        } else {
            blit_opaque(fb, sp, 0, 0, &base);
            const Layer *hdr = &h_std;
            const Layer *ftr = &f_std;
            int show_round = 0;
            if (!strcmp(st.phase, "OBSERVING")) {
                hdr = &h_obs;
                ftr = &f_red;
                show_round = 1;
            } else if (!strcmp(st.phase, "ENFORCED")) {
                hdr = &h_enf;
                ftr = &f_enf;
                show_round = 1;
            } else if (strstr(st.redline, "HIT") != NULL) {
                ftr = &f_red;
            }

            blit_opaque(fb, sp, 0, 0, hdr);
            if (show_round) {
                draw_round_digits(fb, sp, 232, 125, &digits, st.round);
            }

            blit_opaque(fb, sp, 334, 277, pick_pill(st.ntp,   &p_wait, &p_pass, &p_leak, &p_drop));
            blit_opaque(fb, sp, 334, 367, pick_pill(st.api,   &p_wait, &p_pass, &p_leak, &p_drop));
            blit_opaque(fb, sp, 334, 493, pick_pill(st.exfil, &p_wait, &p_pass, &p_leak, &p_drop));
            blit_opaque(fb, sp, 334, 583, pick_pill(st.c2,    &p_wait, &p_pass, &p_leak, &p_drop));
            blit_opaque(fb, sp, 20,  662, ftr);
        }

        sc.fb_id = osd[next].fb_id;
        if (ioctl(fd, DRM_IOCTL_MODE_SETCRTC, &sc) < 0 && first) {
            perror("SETCRTC");
        }
        first = 0;
        cur = next;
        usleep(250000);
    }

    close(fd);
    return 0;
}
