#include "localsend.h"

#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define JSON_MAX_BYTES (16 * 1024 * 1024)
#define JSON_MAX_DEPTH 32
#define ARENA_BLOCK_SIZE 4096

/* ---- Portable string helpers ---- */

int ls_strcasecmp(const char *a, const char *b) {
    if (a == b) return 0;
    if (!a) return -1;
    if (!b) return 1;
    while (*a && *b) {
        int ca = tolower((unsigned char)*a);
        int cb = tolower((unsigned char)*b);
        if (ca != cb) return ca - cb;
        a++;
        b++;
    }
    return tolower((unsigned char)*a) - tolower((unsigned char)*b);
}

int ls_strncasecmp(const char *a, const char *b, size_t n) {
    if (n == 0 || a == b) return 0;
    if (!a) return -1;
    if (!b) return 1;
    for (size_t i = 0; i < n; i++) {
        int ca = tolower((unsigned char)a[i]);
        int cb = tolower((unsigned char)b[i]);
        if (ca != cb || ca == 0) return ca - cb;
    }
    return 0;
}

const char *ls_strcasestr(const char *haystack, const char *needle) {
    if (!haystack || !needle) return NULL;
    if (!*needle) return haystack;
    size_t nlen = strlen(needle);
    for (const char *p = haystack; *p; p++) {
        if (ls_strncasecmp(p, needle, nlen) == 0) return p;
    }
    return NULL;
}

const void *ls_memmem(const void *haystack, size_t hlen, const void *needle, size_t nlen) {
    if (!haystack || !needle) return NULL;
    if (nlen == 0) return haystack;
    if (hlen < nlen) return NULL;
    const uint8_t *h = (const uint8_t *)haystack;
    const uint8_t *n = (const uint8_t *)needle;
    size_t limit = hlen - nlen;
    for (size_t i = 0; i <= limit; i++) {
        if (h[i] == n[0] && memcmp(h + i, n, nlen) == 0) return h + i;
    }
    return NULL;
}

char *ls_strtok_r(char *str, const char *delim, char **saveptr) {
    char *s = str ? str : *saveptr;
    if (!s) return NULL;
    s += strspn(s, delim);
    if (*s == '\0') {
        *saveptr = NULL;
        return NULL;
    }
    char *tok = s;
    s = strpbrk(tok, delim);
    if (!s) {
        *saveptr = NULL;
    } else {
        *s = '\0';
        *saveptr = s + 1;
    }
    return tok;
}

/* ---- String buffer ---- */

void sbuf_init(SBuf *sb, size_t initial_cap) {
    sb->len = 0;
    sb->oom = false;
    sb->cap = initial_cap ? initial_cap : 256;
    sb->data = malloc(sb->cap);
    if (!sb->data) {
        sb->cap = 0;
        sb->oom = true;
        return;
    }
    sb->data[0] = '\0';
}

void sbuf_free(SBuf *sb) {
    free(sb->data);
    sb->data = NULL;
    sb->len = 0;
    sb->cap = 0;
}

static bool sbuf_grow(SBuf *sb, size_t need) {
    if (sb->oom) return false;
    if (need <= sb->cap) return true;
    size_t ncap = sb->cap ? sb->cap : 256;
    while (ncap < need) {
        if (ncap > (SIZE_MAX / 2)) {
            sb->oom = true;
            return false;
        }
        ncap *= 2;
    }
    char *nd = realloc(sb->data, ncap);
    if (!nd) {
        sb->oom = true;
        return false;
    }
    sb->data = nd;
    sb->cap = ncap;
    return true;
}

void sbuf_append(SBuf *sb, const char *s, size_t n) {
    if (!n || sb->oom) return;
    if (sb->len + n + 1 < sb->len) {
        sb->oom = true;
        return;
    }
    if (!sbuf_grow(sb, sb->len + n + 1)) return;
    memcpy(sb->data + sb->len, s, n);
    sb->len += n;
    sb->data[sb->len] = '\0';
}

void sbuf_append_cstr(SBuf *sb, const char *s) {
    if (s) sbuf_append(sb, s, strlen(s));
}

void sbuf_append_ch(SBuf *sb, char c) {
    sbuf_append(sb, &c, 1);
}

void sbuf_appendf(SBuf *sb, const char *fmt, ...) {
    if (sb->oom) return;
    va_list ap;
    va_start(ap, fmt);
    va_list ap2;
    va_copy(ap2, ap);
    int needed = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (needed < 0) {
        va_end(ap2);
        sb->oom = true;
        return;
    }
    if (!sbuf_grow(sb, sb->len + (size_t)needed + 1)) {
        va_end(ap2);
        return;
    }
    vsnprintf(sb->data + sb->len, (size_t)needed + 1, fmt, ap2);
    va_end(ap2);
    sb->len += (size_t)needed;
}

void json_append_escaped(SBuf *sb, const char *s) {
    sbuf_append_ch(sb, '"');
    if (s) {
        for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
            unsigned char c = *p;
            switch (c) {
            case '"':  sbuf_append(sb, "\\\"", 2); break;
            case '\\': sbuf_append(sb, "\\\\", 2); break;
            case '\b': sbuf_append(sb, "\\b", 2); break;
            case '\f': sbuf_append(sb, "\\f", 2); break;
            case '\n': sbuf_append(sb, "\\n", 2); break;
            case '\r': sbuf_append(sb, "\\r", 2); break;
            case '\t': sbuf_append(sb, "\\t", 2); break;
            default:
                if (c < 0x20) {
                    sbuf_appendf(sb, "\\u%04x", c);
                } else {
                    sbuf_append_ch(sb, (char)c);
                }
                break;
            }
        }
    }
    sbuf_append_ch(sb, '"');
}

/* ---- Arena ---- */

struct JArenaBlock {
    struct JArenaBlock *next;
    size_t used;
    size_t cap;
    uint8_t data[];
};

static void *arena_alloc(JDoc *doc, size_t sz, size_t align) {
    JArenaBlock *b = doc->head;
    if (b) {
        size_t off = (b->used + align - 1) & ~(align - 1);
        if (off <= b->cap && sz <= b->cap - off) {
            b->used = off + sz;
            return b->data + off;
        }
    }
    size_t cap = ARENA_BLOCK_SIZE;
    size_t need = sz + align;
    if (need > cap) cap = need;
    JArenaBlock *nb = malloc(sizeof(JArenaBlock) + cap);
    if (!nb) return NULL;
    nb->next = doc->head;
    nb->used = sz;
    nb->cap = cap;
    doc->head = nb;
    return nb->data;
}

/* ---- Parser ---- */

typedef struct {
    JDoc *doc;
    const char *p;
    const char *end;
    int depth;
} JParser;

static void skip_ws(JParser *jp) {
    while (jp->p < jp->end) {
        char c = *jp->p;
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') jp->p++;
        else break;
    }
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool parse_u4(JParser *jp, uint32_t *out) {
    if (jp->end - jp->p < 4) return false;
    uint32_t v = 0;
    for (int i = 0; i < 4; i++) {
        int h = hex_val(jp->p[i]);
        if (h < 0) return false;
        v = (v << 4) | (uint32_t)h;
    }
    jp->p += 4;
    *out = v;
    return true;
}

static void utf8_append(SBuf *sb, uint32_t cp) {
    if (cp <= 0x7F) {
        sbuf_append_ch(sb, (char)cp);
    } else if (cp <= 0x7FF) {
        char buf[2] = { (char)(0xC0 | (cp >> 6)), (char)(0x80 | (cp & 0x3F)) };
        sbuf_append(sb, buf, 2);
    } else if (cp <= 0xFFFF) {
        char buf[3] = {
            (char)(0xE0 | (cp >> 12)),
            (char)(0x80 | ((cp >> 6) & 0x3F)),
            (char)(0x80 | (cp & 0x3F))
        };
        sbuf_append(sb, buf, 3);
    } else if (cp <= 0x10FFFF) {
        char buf[4] = {
            (char)(0xF0 | (cp >> 18)),
            (char)(0x80 | ((cp >> 12) & 0x3F)),
            (char)(0x80 | ((cp >> 6) & 0x3F)),
            (char)(0x80 | (cp & 0x3F))
        };
        sbuf_append(sb, buf, 4);
    }
}

static char *parse_string_raw(JParser *jp) {
    if (jp->p >= jp->end || *jp->p != '"') return NULL;
    jp->p++;
    const char *scan = jp->p;
    while (scan < jp->end) {
        unsigned char c = (unsigned char)*scan;
        if (c == '"') {
            size_t len = (size_t)(scan - jp->p);
            char *out = arena_alloc(jp->doc, len + 1, 1);
            if (!out) return NULL;
            memcpy(out, jp->p, len);
            out[len] = '\0';
            jp->p = scan + 1;
            return out;
        }
        if (c == '\\' || c < 0x20) break;
        scan++;
    }

    SBuf sb;
    sbuf_init(&sb, 64);
    while (jp->p < jp->end) {
        unsigned char c = (unsigned char)*jp->p++;
        if (c == '"') {
            char *out = arena_alloc(jp->doc, sb.len + 1, 1);
            if (!out || sb.oom) {
                sbuf_free(&sb);
                return NULL;
            }
            memcpy(out, sb.data, sb.len + 1);
            sbuf_free(&sb);
            return out;
        }
        if (c < 0x20) {
            sbuf_free(&sb);
            return NULL;
        }
        if (c != '\\') {
            sbuf_append_ch(&sb, (char)c);
            continue;
        }
        if (jp->p >= jp->end) {
            sbuf_free(&sb);
            return NULL;
        }
        char esc = *jp->p++;
        switch (esc) {
        case '"':  sbuf_append_ch(&sb, '"'); break;
        case '\\': sbuf_append_ch(&sb, '\\'); break;
        case '/':  sbuf_append_ch(&sb, '/'); break;
        case 'b':  sbuf_append_ch(&sb, '\b'); break;
        case 'f':  sbuf_append_ch(&sb, '\f'); break;
        case 'n':  sbuf_append_ch(&sb, '\n'); break;
        case 'r':  sbuf_append_ch(&sb, '\r'); break;
        case 't':  sbuf_append_ch(&sb, '\t'); break;
        case 'u': {
            uint32_t cp1 = 0;
            if (!parse_u4(jp, &cp1)) {
                sbuf_free(&sb);
                return NULL;
            }
            if (cp1 >= 0xD800 && cp1 <= 0xDBFF) {
                if (jp->end - jp->p >= 2 && jp->p[0] == '\\' && jp->p[1] == 'u') {
                    jp->p += 2;
                    uint32_t cp2 = 0;
                    if (!parse_u4(jp, &cp2) || cp2 < 0xDC00 || cp2 > 0xDFFF) {
                        sbuf_free(&sb);
                        return NULL;
                    }
                    uint32_t full = 0x10000 + (((cp1 - 0xD800) << 10) | (cp2 - 0xDC00));
                    utf8_append(&sb, full);
                } else {
                    utf8_append(&sb, 0xFFFD);
                }
            } else {
                utf8_append(&sb, cp1);
            }
            break;
        }
        default:
            sbuf_free(&sb);
            return NULL;
        }
    }
    sbuf_free(&sb);
    return NULL;
}

static JVal *parse_value(JParser *jp);

static JVal *parse_array(JParser *jp) {
    if (jp->depth >= JSON_MAX_DEPTH) return NULL;
    jp->depth++;
    jp->p++;
    skip_ws(jp);

    JVal *v = arena_alloc(jp->doc, sizeof(JVal), _Alignof(JVal));
    if (!v) return NULL;
    v->type = J_ARRAY;
    v->u.arr.items = NULL;
    v->u.arr.count = 0;

    if (jp->p < jp->end && *jp->p == ']') {
        jp->p++;
        jp->depth--;
        return v;
    }

    size_t cap = 8;
    JVal **tmp = malloc(cap * sizeof(JVal *));
    if (!tmp) return NULL;

    while (true) {
        skip_ws(jp);
        JVal *elem = parse_value(jp);
        if (!elem) {
            free(tmp);
            return NULL;
        }
        if (v->u.arr.count == cap) {
            cap *= 2;
            JVal **nt = realloc(tmp, cap * sizeof(JVal *));
            if (!nt) {
                free(tmp);
                return NULL;
            }
            tmp = nt;
        }
        tmp[v->u.arr.count++] = elem;
        skip_ws(jp);
        if (jp->p >= jp->end) {
            free(tmp);
            return NULL;
        }
        if (*jp->p == ']') {
            jp->p++;
            break;
        }
        if (*jp->p != ',') {
            free(tmp);
            return NULL;
        }
        jp->p++;
    }

    v->u.arr.items = arena_alloc(jp->doc, v->u.arr.count * sizeof(JVal *), _Alignof(JVal *));
    if (!v->u.arr.items) {
        free(tmp);
        return NULL;
    }
    memcpy(v->u.arr.items, tmp, v->u.arr.count * sizeof(JVal *));
    free(tmp);
    jp->depth--;
    return v;
}

static JVal *parse_object(JParser *jp) {
    if (jp->depth >= JSON_MAX_DEPTH) return NULL;
    jp->depth++;
    jp->p++;
    skip_ws(jp);

    JVal *v = arena_alloc(jp->doc, sizeof(JVal), _Alignof(JVal));
    if (!v) return NULL;
    v->type = J_OBJECT;
    v->u.obj.items = NULL;
    v->u.obj.count = 0;

    if (jp->p < jp->end && *jp->p == '}') {
        jp->p++;
        jp->depth--;
        return v;
    }

    size_t cap = 8;
    JKV *tmp = malloc(cap * sizeof(JKV));
    if (!tmp) return NULL;

    while (true) {
        skip_ws(jp);
        char *key = parse_string_raw(jp);
        if (!key) {
            free(tmp);
            return NULL;
        }
        skip_ws(jp);
        if (jp->p >= jp->end || *jp->p != ':') {
            free(tmp);
            return NULL;
        }
        jp->p++;
        skip_ws(jp);
        JVal *val = parse_value(jp);
        if (!val) {
            free(tmp);
            return NULL;
        }
        if (v->u.obj.count == cap) {
            cap *= 2;
            JKV *nt = realloc(tmp, cap * sizeof(JKV));
            if (!nt) {
                free(tmp);
                return NULL;
            }
            tmp = nt;
        }
        tmp[v->u.obj.count++] = (JKV){ .key = key, .val = val };
        skip_ws(jp);
        if (jp->p >= jp->end) {
            free(tmp);
            return NULL;
        }
        if (*jp->p == '}') {
            jp->p++;
            break;
        }
        if (*jp->p != ',') {
            free(tmp);
            return NULL;
        }
        jp->p++;
    }

    v->u.obj.items = arena_alloc(jp->doc, v->u.obj.count * sizeof(JKV), _Alignof(JKV));
    if (!v->u.obj.items) {
        free(tmp);
        return NULL;
    }
    memcpy(v->u.obj.items, tmp, v->u.obj.count * sizeof(JKV));
    free(tmp);
    jp->depth--;
    return v;
}

static JVal *parse_number(JParser *jp) {
    const char *start = jp->p;
    if (*jp->p == '-') jp->p++;
    if (jp->p >= jp->end) return NULL;
    if (*jp->p == '0') {
        jp->p++;
    } else if (isdigit((unsigned char)*jp->p)) {
        while (jp->p < jp->end && isdigit((unsigned char)*jp->p)) jp->p++;
    } else {
        return NULL;
    }
    bool is_float = false;
    if (jp->p < jp->end && *jp->p == '.') {
        is_float = true;
        jp->p++;
        if (jp->p >= jp->end || !isdigit((unsigned char)*jp->p)) return NULL;
        while (jp->p < jp->end && isdigit((unsigned char)*jp->p)) jp->p++;
    }
    if (jp->p < jp->end && (*jp->p == 'e' || *jp->p == 'E')) {
        is_float = true;
        jp->p++;
        if (jp->p < jp->end && (*jp->p == '+' || *jp->p == '-')) jp->p++;
        if (jp->p >= jp->end || !isdigit((unsigned char)*jp->p)) return NULL;
        while (jp->p < jp->end && isdigit((unsigned char)*jp->p)) jp->p++;
    }
    size_t len = (size_t)(jp->p - start);
    char buf[128];
    if (len >= sizeof(buf)) return NULL;
    memcpy(buf, start, len);
    buf[len] = '\0';

    JVal *v = arena_alloc(jp->doc, sizeof(JVal), _Alignof(JVal));
    if (!v) return NULL;
    if (is_float) {
        v->type = J_DOUBLE;
        v->u.d = strtod(buf, NULL);
    } else {
        v->type = J_INT;
        v->u.i = strtoll(buf, NULL, 10);
    }
    return v;
}

static JVal *parse_value(JParser *jp) {
    skip_ws(jp);
    if (jp->p >= jp->end) return NULL;
    char c = *jp->p;
    if (c == '{') return parse_object(jp);
    if (c == '[') return parse_array(jp);
    if (c == '"') {
        char *s = parse_string_raw(jp);
        if (!s) return NULL;
        JVal *v = arena_alloc(jp->doc, sizeof(JVal), _Alignof(JVal));
        if (!v) return NULL;
        v->type = J_STR;
        v->u.s = s;
        return v;
    }
    if (c == '-' || isdigit((unsigned char)c)) return parse_number(jp);
    if (jp->end - jp->p >= 4 && memcmp(jp->p, "true", 4) == 0) {
        jp->p += 4;
        JVal *v = arena_alloc(jp->doc, sizeof(JVal), _Alignof(JVal));
        if (!v) return NULL;
        v->type = J_BOOL;
        v->u.b = true;
        return v;
    }
    if (jp->end - jp->p >= 5 && memcmp(jp->p, "false", 5) == 0) {
        jp->p += 5;
        JVal *v = arena_alloc(jp->doc, sizeof(JVal), _Alignof(JVal));
        if (!v) return NULL;
        v->type = J_BOOL;
        v->u.b = false;
        return v;
    }
    if (jp->end - jp->p >= 4 && memcmp(jp->p, "null", 4) == 0) {
        jp->p += 4;
        JVal *v = arena_alloc(jp->doc, sizeof(JVal), _Alignof(JVal));
        if (!v) return NULL;
        v->type = J_NULL;
        return v;
    }
    return NULL;
}

JDoc *json_parse(const char *src, size_t len) {
    if (!src || len == 0 || len > JSON_MAX_BYTES) return NULL;
    JDoc *doc = calloc(1, sizeof(JDoc));
    if (!doc) return NULL;
    JParser jp = { .doc = doc, .p = src, .end = src + len, .depth = 0 };
    doc->root = parse_value(&jp);
    if (!doc->root) {
        json_free(doc);
        return NULL;
    }
    skip_ws(&jp);
    if (jp.p != jp.end) {
        json_free(doc);
        return NULL;
    }
    return doc;
}

void json_free(JDoc *doc) {
    if (!doc) return;
    JArenaBlock *b = doc->head;
    while (b) {
        JArenaBlock *next = b->next;
        free(b);
        b = next;
    }
    free(doc);
}

const JVal *jobj_get(const JVal *obj, const char *key) {
    if (!obj || obj->type != J_OBJECT || !key) return NULL;
    for (size_t i = 0; i < obj->u.obj.count; i++) {
        if (strcmp(obj->u.obj.items[i].key, key) == 0)
            return obj->u.obj.items[i].val;
    }
    return NULL;
}

const char *jstr(const JVal *v) {
    return (v && v->type == J_STR) ? v->u.s : NULL;
}

int64_t jint(const JVal *v, int64_t fallback) {
    if (!v) return fallback;
    if (v->type == J_INT) return v->u.i;
    if (v->type == J_DOUBLE) return (int64_t)v->u.d;
    return fallback;
}

bool jbool(const JVal *v, bool fallback) {
    if (!v) return fallback;
    if (v->type == J_BOOL) return v->u.b;
    if (v->type == J_INT) return v->u.i != 0;
    return fallback;
}
