#include <stdint.h>
#include <stddef.h>
#include "fb.h"
#include "serial.h"
#include "font8x16.h"

/* Multiboot2 boot information. */
#define MB2_BOOTLOADER_MAGIC 0x36D76289u
#define MB2_TAG_END          0u
#define MB2_TAG_FRAMEBUFFER  8u

struct mb2_fb_tag {
    uint32_t type;
    uint32_t size;
    uint64_t addr;
    uint32_t pitch;
    uint32_t width;
    uint32_t height;
    uint8_t  bpp;
    uint8_t  fb_type; /* 0 indexed, 1 RGB, 2 EGA text */
    uint16_t reserved;
    /* RGB colour info follows for fb_type == 1. */
    uint32_t red_mask;
    uint32_t green_mask;
    uint32_t blue_mask;
} __attribute__((packed));

static volatile uint8_t *fb_base;
static uint32_t fb_pitch, fb_width, fb_height;
static uint8_t fb_bpp, fb_type; /* 1 = RGB direct, 2 = EGA text */
static uint32_t fb_rmask, fb_gmask, fb_bmask;
static uint32_t fb_scale = 1;
static uint32_t fb_cols, fb_rows, fb_cx, fb_cy;
static uint32_t fb_cw, fb_ch; /* character cell size in pixels */
static int fb_ready;

static void mem_copy(uint8_t *dst, const uint8_t *src, uint32_t n)
{
    if (dst < src) {
        for (uint32_t i = 0; i < n; i++) dst[i] = src[i];
    } else {
        for (uint32_t i = n; i > 0; i--) dst[i - 1] = src[i - 1];
    }
}

static void mem_set(uint8_t *dst, uint8_t v, uint32_t n)
{
    for (uint32_t i = 0; i < n; i++) dst[i] = v;
}

static uint32_t ctz32(uint32_t v)
{
    uint32_t n = 0;
    if (!v) return 0;
    while (!(v & 1u)) { v >>= 1; n++; }
    return n;
}

static uint32_t popcount32(uint32_t v)
{
    uint32_t n = 0;
    while (v) { n += v & 1u; v >>= 1; }
    return n;
}

static uint32_t apply_mask(uint32_t mask, uint8_t v)
{
    if (!mask) return 0;
    uint32_t shift = ctz32(mask);
    uint32_t bits = popcount32(mask);
    if (bits > 8) bits = 8;
    uint32_t max = (1u << bits) - 1u;
    uint32_t scaled = ((uint32_t)v * max + 127u) / 255u;
    return (scaled << shift) & mask;
}

static uint32_t rgb(uint8_t r, uint8_t g, uint8_t b)
{
    return apply_mask(fb_rmask, r) | apply_mask(fb_gmask, g) |
           apply_mask(fb_bmask, b);
}

static void put_pixel(uint32_t x, uint32_t y, uint32_t color)
{
    if (x >= fb_width || y >= fb_height) return;
    volatile uint8_t *p = fb_base + (uint64_t)y * fb_pitch +
                          (uint64_t)x * (fb_bpp / 8u);
    if (fb_bpp == 32) {
        *(volatile uint32_t *)p = color;
    } else if (fb_bpp == 24) {
        p[0] = (uint8_t)(color & 0xFFu);
        p[1] = (uint8_t)((color >> 8) & 0xFFu);
        p[2] = (uint8_t)((color >> 16) & 0xFFu);
    } else if (fb_bpp == 16) {
        *(volatile uint16_t *)p = (uint16_t)color;
    } else if (fb_bpp == 8) {
        *p = (uint8_t)color;
    }
}

static void fb_clear_rows(uint32_t y0, uint32_t y1)
{
    uint32_t bg = rgb(8, 14, 24);
    for (uint32_t y = y0; y < y1 && y < fb_height; y++) {
        volatile uint8_t *row = fb_base + (uint64_t)y * fb_pitch;
        uint32_t bytes = fb_width * (fb_bpp / 8u);
        if (fb_bpp == 32) {
            for (uint32_t x = 0; x < fb_width; x++)
                ((volatile uint32_t *)row)[x] = bg;
        } else if (fb_bpp == 24) {
            for (uint32_t x = 0; x < fb_width; x++) {
                row[x * 3 + 0] = (uint8_t)(bg & 0xFFu);
                row[x * 3 + 1] = (uint8_t)((bg >> 8) & 0xFFu);
                row[x * 3 + 2] = (uint8_t)((bg >> 16) & 0xFFu);
            }
        } else if (fb_bpp == 16) {
            for (uint32_t x = 0; x < fb_width; x++)
                ((volatile uint16_t *)row)[x] = (uint16_t)bg;
        } else {
            mem_set((uint8_t *)row, (uint8_t)bg, bytes);
        }
    }
}

static void fb_scroll(void)
{
    if (fb_type == 2) {
        volatile uint16_t *vga = (volatile uint16_t *)fb_base;
        uint32_t cols = fb_cols;
        for (uint32_t r = 1; r < fb_rows; r++)
            for (uint32_t c = 0; c < cols; c++)
                vga[(r - 1) * cols + c] = vga[r * cols + c];
        for (uint32_t c = 0; c < cols; c++)
            vga[(fb_rows - 1) * cols + c] = (uint16_t)(' ' | (0x07u << 8));
        return;
    }
    uint32_t shift = fb_ch;
    uint32_t keep = fb_height > shift ? fb_height - shift : 0;
    for (uint32_t y = 0; y < keep; y++)
        mem_copy((uint8_t *)(fb_base + (uint64_t)y * fb_pitch),
                 (const uint8_t *)(fb_base + (uint64_t)(y + shift) * fb_pitch),
                 fb_pitch);
    fb_clear_rows(keep, fb_height);
}

static void fb_draw_glyph(uint32_t cx, uint32_t cy, uint8_t ch)
{
    if (ch < 32 || ch > 126) ch = '?';
    const uint8_t *glyph = font8x16[ch - 32];
    uint32_t bg = rgb(8, 14, 24);
    uint32_t fg = rgb(230, 238, 248);
    if (fb_type == 2) {
        volatile uint16_t *vga = (volatile uint16_t *)fb_base;
        vga[cy * fb_cols + cx] = (uint16_t)ch | (0x07u << 8);
        return;
    }
    uint32_t px = cx * fb_cw;
    uint32_t py = cy * fb_ch;
    for (uint32_t gy = 0; gy < FONT_H; gy++) {
        uint8_t bits = glyph[gy];
        for (uint32_t gx = 0; gx < FONT_W; gx++) {
            uint32_t color = (bits & (0x80u >> gx)) ? fg : bg;
            for (uint32_t sy = 0; sy < fb_scale; sy++)
                for (uint32_t sx = 0; sx < fb_scale; sx++)
                    put_pixel(px + gx * fb_scale + sx, py + gy * fb_scale + sy, color);
        }
    }
}

static void fb_newline(void)
{
    fb_cx = 0;
    if (fb_cy + 1 >= fb_rows) {
        fb_scroll();
        fb_cy = fb_rows - 1;
    } else {
        fb_cy++;
    }
}

void fb_putc(char c)
{
    if (!fb_ready) return;
    if (c == '\r') { fb_cx = 0; return; }
    if (c == '\n') { fb_newline(); return; }
    if (c == '\b') { if (fb_cx > 0) fb_cx--; return; }
    if (c == '\t') {
        uint32_t next = (fb_cx + 8u) & ~7u;
        while (fb_cx < next) {
            if (fb_cx >= fb_cols) fb_newline();
            fb_draw_glyph(fb_cx, fb_cy, ' ');
            fb_cx++;
        }
        return;
    }
    if ((unsigned char)c < 32) return;
    if (fb_cx >= fb_cols) fb_newline();
    fb_draw_glyph(fb_cx, fb_cy, (uint8_t)c);
    fb_cx++;
    if (fb_cx >= fb_cols) {
        /* Defer the wrap until the next glyph so trailing columns stay intact. */
        fb_newline();
    }
}

int fb_init(uint32_t mb2_magic, uint32_t mb2_info)
{
    fb_base = 0;
    fb_ready = 0;
    fb_type = 0;
    if (mb2_magic == MB2_BOOTLOADER_MAGIC && mb2_info != 0) {
        const uint8_t *info = (const uint8_t *)(uintptr_t)mb2_info;
        uint32_t total = *(const volatile uint32_t *)info;
        if (total > 8 && total < 0x20000u) {
            uint32_t off = 8;
            while (off + 8 <= total) {
                uint32_t type = *(const volatile uint32_t *)(info + off);
                uint32_t size = *(const volatile uint32_t *)(info + off + 4);
                if (type == MB2_TAG_END) break;
                if (size < 8 || off + size > total) break;
                if (type == MB2_TAG_FRAMEBUFFER && size >= 32) {
                    const struct mb2_fb_tag *t =
                        (const struct mb2_fb_tag *)(info + off);
                    uint64_t addr = t->addr;
                    uint32_t pitch = t->pitch;
                    uint32_t w = t->width, h = t->height;
                    uint8_t bpp = t->bpp, ftype = t->fb_type;
                    if (ftype == 1 && (bpp == 16 || bpp == 24 || bpp == 32) &&
                        w > 0 && h > 0 && pitch >= w * (bpp / 8u) &&
                        addr >= 0x1000ULL && addr < 0x100000000ULL) {
                        fb_base = (volatile uint8_t *)(uintptr_t)addr;
                        fb_pitch = pitch;
                        fb_width = w;
                        fb_height = h;
                        fb_bpp = bpp;
                        fb_type = 1;
                        fb_rmask = (size >= 44 && t->red_mask) ? t->red_mask : 0x00FF0000u;
                        fb_gmask = (size >= 44 && t->green_mask) ? t->green_mask : 0x0000FF00u;
                        fb_bmask = (size >= 44 && t->blue_mask) ? t->blue_mask : 0x000000FFu;
                        fb_scale = (w >= 1600u && h >= 900u) ? 2u : 1u;
                        fb_cw = FONT_W * fb_scale;
                        fb_ch = FONT_H * fb_scale;
                        fb_cols = w / fb_cw;
                        fb_rows = h / fb_ch;
                        if (fb_cols == 0) fb_cols = 1;
                        if (fb_rows == 0) fb_rows = 1;
                        fb_cx = fb_cy = 0;
                        fb_ready = 1;
                        fb_clear_rows(0, h);
                        serial_print_hex("[FB] GOP framebuffer addr=", addr);
                        serial_print_hex(" w=", w);
                        serial_print_hex(" h=", h);
                        serial_print_hex(" bpp=", bpp);
                        serial_print_hex(" pitch=", pitch);
                        serial_print_hex(" cols=", fb_cols);
                        serial_print_hex(" rows=", fb_rows);
                        serial_puts(" (mirrored with COM1)\n");
                        return 0;
                    }
                    if (ftype == 2 && w > 0 && h > 0 && addr >= 0x1000ULL) {
                        fb_base = (volatile uint8_t *)(uintptr_t)addr;
                        fb_pitch = pitch;
                        fb_width = w;
                        fb_height = h;
                        fb_bpp = 16;
                        fb_type = 2;
                        fb_scale = 1;
                        fb_cw = 1;
                        fb_ch = 1;
                        fb_cols = w;
                        fb_rows = h;
                        fb_cx = fb_cy = 0;
                        fb_ready = 1;
                        serial_print_hex("[FB] EGA text console addr=", addr);
                        serial_print_hex(" cols=", w);
                        serial_print_hex(" rows=", h);
                        serial_puts(" (mirrored with COM1)\n");
                        return 0;
                    }
                }
                off = (off + size + 7u) & ~7u;
            }
        }
    }
    /* Legacy VGA text fallback (80x25 at 0xB8000). */
    fb_base = (volatile uint8_t *)(uintptr_t)0xB8000;
    fb_pitch = 160;
    fb_width = 80;
    fb_height = 25;
    fb_bpp = 16;
    fb_type = 2;
    fb_scale = 1;
    fb_cw = 1;
    fb_ch = 1;
    fb_cols = 80;
    fb_rows = 25;
    fb_cx = fb_cy = 0;
    fb_ready = 1;
    serial_puts("[FB] no Multiboot2 framebuffer tag; using VGA text 80x25 at 0xB8000 (mirrored with COM1)\n");
    return 1;
}
