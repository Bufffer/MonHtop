/*
  process_monitor.c
  Minimal "htop"-like process monitor (Linux, /proc)
  Features:
   - PID, USER, %CPU, %MEM, RSS, CMD
   - CPU% computed using jiffies delta (proc utime+stime)
   - Memory% computed using VmTotal and RSS
   - Ncurses-based UI, q to quit
  Build:
    gcc -O2 -Wall -std=c11 -o pmon process_monitor.c -lncurses
*/

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <unistd.h>
#include <ctype.h>
#include <pwd.h>
#include <time.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <errno.h>
#include <stdint.h>
#include <ncurses.h>

#define CMDLINE_LEN 512
#define USERNAME_LEN 32
#define MAX_PROCS 4096

typedef unsigned long long ull;

typedef struct {
    pid_t pid;
    uid_t uid;
    char user[USERNAME_LEN];
    char cmd[CMDLINE_LEN];
    ull utime;
    ull stime;
    ull total_time; /* utime+stime */
    ull prev_total_time; /* previous sample */
    unsigned long vsize;
    long rss_pages;
    double cpu_percent;
    double mem_percent;
    ull rss_bytes;
} proc_info_t;

typedef struct {
    pid_t pid;
    ull prev_total;
} prev_entry_t;

/* Simple prev map: dynamic array */
typedef struct {
    prev_entry_t *arr;
    size_t size;
    size_t capacity;
} prev_map_t;

static const long page_size = 0; /* will init in main */

static void prev_map_init(prev_map_t *m) {
    m->arr = NULL; m->size = 0; m->capacity = 0;
}
static void prev_map_free(prev_map_t *m) { free(m->arr); m->arr = NULL; m->size=0; m->capacity=0; }
static void prev_map_set(prev_map_t *m, pid_t pid, ull val) {
    for (size_t i=0;i<m->size;i++){
        if (m->arr[i].pid == pid) { m->arr[i].prev_total = val; return; }
    }
    if (m->size == m->capacity) {
        size_t newcap = m->capacity? m->capacity*2 : 256;
        prev_entry_t *n = realloc(m->arr, newcap * sizeof(prev_entry_t));
        if (!n) return;
        m->arr = n; m->capacity = newcap;
    }
    m->arr[m->size].pid = pid;
    m->arr[m->size].prev_total = val;
    m->size++;
}
static ull prev_map_get(prev_map_t *m, pid_t pid) {
    for (size_t i=0;i<m->size;i++) if (m->arr[i].pid == pid) return m->arr[i].prev_total;
    return 0;
}

/* Read first line "cpu  ..." and return sum of relevant fields (user+nice+system+idle+iowait+irq+softirq+steal) */
static int read_total_cpu(ull *out_total, ull *out_idle) {
    FILE *f = fopen("/proc/stat","r");
    if (!f) return -1;
    char line[512];
    if (!fgets(line, sizeof(line), f)) { fclose(f); return -1; }
    fclose(f);
    /* parse tokens */
    // format: cpu  user nice system idle iowait irq softirq steal guest guest_nice
    char cpu_label[8];
    ull user=0, nice=0, system=0, idle=0, iowait=0, irq=0, softirq=0, steal=0;
    int matched = sscanf(line, "%s %llu %llu %llu %llu %llu %llu %llu %llu",
                         cpu_label, &user, &nice, &system, &idle, &iowait, &irq, &softirq, &steal);
    if (matched < 5) return -1;
    ull total = user + nice + system + idle + iowait + irq + softirq + steal;
    if (out_total) *out_total = total;
    if (out_idle) *out_idle = idle + iowait;
    return 0;
}

/* Read /proc/meminfo MemTotal (kB) */
static int read_mem_total_kb(unsigned long *out_kb) {
    FILE *f = fopen("/proc/meminfo","r");
    if (!f) return -1;
    char line[256];
    unsigned long memtotal_kb = 0;
    while (fgets(line,sizeof(line),f)) {
        if (sscanf(line,"MemTotal: %lu kB",&memtotal_kb) == 1) break;
    }
    fclose(f);
    if (memtotal_kb==0) return -1;
    *out_kb = memtotal_kb;
    return 0;
}

/* Utility: check string all digits */
static int is_digits(const char *s) {
    for (; *s; ++s) if (!isdigit((unsigned char)*s)) return 0;
    return 1;
}

/* Read /proc/<pid>/stat: extract utime, stime, vsize, rss */
static int read_stat_fields(pid_t pid, ull *out_utime, ull *out_stime, unsigned long *out_vsize, long *out_rss_pages) {
    char path[128];
    snprintf(path,sizeof(path),"/proc/%d/stat", pid);
    FILE *f = fopen(path,"r");
    if (!f) return -1;
    char buf[2048];
    if (!fgets(buf, sizeof(buf), f)) { fclose(f); return -1; }
    fclose(f);

    /* locate the ')' that ends comm */
    char *rparen = strrchr(buf, ')');
    if (!rparen) return -1;
    char *p = rparen + 2; /* skip ") " */
    /* tokens starting from state */
    /* utime is token 12 after ')' (field 14 overall), stime 13, vsize is field 23 overall -> token 21 after ')', rss = token 22 after ')' */
    const int UTIME_TOKEN = 12;
    const int STIME_TOKEN = 13;
    const int VSIZE_TOKEN = 21 + 2; /* to be safe, we'll parse by scanning tokens */
    unsigned long long utime=0, stime=0, vsize=0;
    long rss_pages=0;

    /* Tokenize */
    int idx = 1;
    char *save;
    char *tok = strtok_r(p, " ", &save);
    while (tok) {
        if (idx == UTIME_TOKEN) utime = strtoull(tok, NULL, 10);
        else if (idx == STIME_TOKEN) stime = strtoull(tok, NULL, 10);
        else if (idx == 21) vsize = strtoul(tok, NULL, 10); /* vsize position: 21 after ')' ? safer: we parse relative positions based on known offsets */
        else if (idx == 22) rss_pages = strtol(tok, NULL, 10);
        tok = strtok_r(NULL, " ", &save);
        idx++;
    }

    if (out_utime) *out_utime = utime;
    if (out_stime) *out_stime = stime;
    if (out_vsize) *out_vsize = (unsigned long)vsize;
    if (out_rss_pages) *out_rss_pages = rss_pages;
    return 0;
}

/* Read /proc/<pid>/status to get Uid and optionally VmRSS (kB) */
static int read_status_fields(pid_t pid, uid_t *out_uid, unsigned long *out_vmrss_kb) {
    char path[128];
    snprintf(path,sizeof(path),"/proc/%d/status", pid);
    FILE *f = fopen(path,"r");
    if (!f) return -1;
    char line[256];
    uid_t uid = (uid_t)-1;
    unsigned long vmrss_kb = 0;
    while (fgets(line,sizeof(line),f)) {
        if (strncmp(line, "Uid:", 4) == 0) {
            /* format: Uid:    real    effective    saved_set   fs */
            unsigned int real=0;
            if (sscanf(line,"Uid:\t%u",&real) == 1) uid = (uid_t)real;
        } else if (strncmp(line, "VmRSS:", 6) == 0) {
            unsigned long v;
            if (sscanf(line,"VmRSS: %lu kB", &v) == 1) vmrss_kb = v;
        }
    }
    fclose(f);
    if (out_uid && uid != (uid_t)-1) *out_uid = uid;
    if (out_vmrss_kb && vmrss_kb) *out_vmrss_kb = vmrss_kb;
    return 0;
}

/* Read command-line; if empty, use comm */
static void read_cmdline(pid_t pid, char *out, size_t outsz) {
    char path[128];
    snprintf(path,sizeof(path),"/proc/%d/cmdline", pid);
    FILE *f = fopen(path,"r");
    out[0] = '\0';
    if (!f) return;
    size_t r = fread(out,1,outsz-1,f);
    fclose(f);
    if (r == 0) {
        /* fallback to /proc/<pid>/comm */
        snprintf(path,sizeof(path),"/proc/%d/comm", pid);
        FILE *g = fopen(path,"r");
        if (!g) return;
        if (fgets(out, outsz, g)) {
            size_t L = strlen(out);
            if (L && out[L-1]=='\n') out[L-1]='\0';
        }
        fclose(g);
        return;
    }
    /* cmdline uses \0 separators; replace with spaces */
    for (size_t i=0;i<r;i++) if (out[i]=='\0') out[i] = ' ';
    out[r] = '\0';
}

/* Read all processes into array, return count */
static int scan_procs(proc_info_t *procs, int max_procs) {
    DIR *d = opendir("/proc");
    if (!d) return -1;
    struct dirent *ent;
    int count = 0;
    while ((ent = readdir(d)) != NULL) {
        if (!is_digits(ent->d_name)) continue;
        pid_t pid = (pid_t)atoi(ent->d_name);
        if (pid <= 0) continue;
        if (count >= max_procs) break;
        proc_info_t *p = &procs[count];
        memset(p,0,sizeof(proc_info_t));
        p->pid = pid;
        /* stat */
        ull utime=0, stime=0;
        unsigned long vsize=0;
        long rss_pages=0;
        if (read_stat_fields(pid, &utime, &stime, &vsize, &rss_pages) != 0) continue;
        p->utime = utime;
        p->stime = stime;
        p->total_time = utime + stime;
        p->vsize = vsize;
        p->rss_pages = rss_pages;

        /* status */
        uid_t uid=0;
        unsigned long vmrss_kb = 0;
        read_status_fields(pid, &uid, &vmrss_kb);
        p->uid = uid;

        /* cmdline */
        read_cmdline(pid, p->cmd, sizeof(p->cmd));
        if (p->cmd[0] == '\0') snprintf(p->cmd, sizeof(p->cmd), "[%d]", pid);

        /* user name */
        struct passwd *pw = getpwuid(p->uid);
        if (pw) strncpy(p->user, pw->pw_name, sizeof(p->user)-1);
        else snprintf(p->user, sizeof(p->user), "%u", (unsigned int)p->uid);

        /* compute rss bytes from pages if available */
        long ps = sysconf(_SC_PAGESIZE);
        if (ps <= 0) ps = 4096;
        p->rss_bytes = (ull)(p->rss_pages > 0 ? (ull)p->rss_pages * (ull)ps : (ull)vmrss_kb * 1024ULL);

        count++;
    }
    closedir(d);
    return count;
}

static int cmp_cpu_desc(const void *a, const void *b) {
    const proc_info_t *pa = (const proc_info_t*)a;
    const proc_info_t *pb = (const proc_info_t*)b;
    if (pa->cpu_percent < pb->cpu_percent) return 1;
    if (pa->cpu_percent > pb->cpu_percent) return -1;
    return (pa->pid < pb->pid) ? -1 : 1;
}

static void draw_header(WINDOW *w, ull total_cpu_delta, ull busy_delta, unsigned long mem_total_kb, double cpu_util_percent) {
    int cols = getmaxx(w);
    mvwprintw(w,0,0," pmon - q:quit | Processes: update interval | CPU: %.1f%%  MemTotal: %lu MB",
              cpu_util_percent, mem_total_kb/1024UL);
    for (int i= (int)strlen(" pmon - q:quit | Processes: update interval | CPU: 100.0%  MemTotal: 99999 MB"); i<cols; ++i) mvwaddch(w, 0, i, ' ');
}

int main(int argc, char **argv) {
    int opt;
    int interval = 1;
    int topn = 20;
    while ((opt = getopt(argc, argv, "i:n:")) != -1) {
        switch (opt) {
            case 'i': interval = atoi(optarg); if (interval <= 0) interval = 1; break;
            case 'n': topn = atoi(optarg); if (topn <= 0) topn = 20; break;
            default: break;
        }
    }

    /* prepare previous values */
    prev_map_t prev_map;
    prev_map_init(&prev_map);
    ull prev_total_cpu = 0;
    ull prev_idle = 0;

    /* ncurses init */
    initscr();
    cbreak();
    noecho();
    nodelay(stdscr, TRUE); /* non-blocking getch */
    keypad(stdscr, TRUE);
    curs_set(0);
    int rows, cols;

    proc_info_t *procs = malloc(sizeof(proc_info_t) * MAX_PROCS);
    if (!procs) {
        endwin();
        fprintf(stderr, "malloc failed\n"); return 1;
    }

    while (1) {
        /* handle input */
        int ch = getch();
        if (ch == 'q' || ch == 'Q') break;

        /* get system values */
        ull total_cpu = 0;
        ull idle = 0;
        if (read_total_cpu(&total_cpu, &idle) != 0) total_cpu = 0;
        unsigned long mem_total_kb = 0;
        read_mem_total_kb(&mem_total_kb);

        int n = scan_procs(procs, MAX_PROCS);
        if (n < 0) n = 0;

        ull total_delta = (prev_total_cpu == 0) ? 0 : (total_cpu - prev_total_cpu);
        ull idle_delta = (prev_idle == 0) ? 0 : (idle - prev_idle);
        ull busy_delta = (total_delta > idle_delta) ? (total_delta - idle_delta) : 0;
        double cpu_util_percent = 0.0;
        if (total_delta > 0) cpu_util_percent = (100.0 * (double)busy_delta / (double)total_delta);

        /* compute per-process CPU% and MEM% */
        for (int i=0;i<n;i++) {
            proc_info_t *p = &procs[i];
            ull prev = prev_map_get(&prev_map, p->pid);
            ull delta_proc = (prev == 0) ? 0 : (p->total_time - prev);
            double cpu_pct = 0.0;
            if (total_delta > 0) cpu_pct = 100.0 * (double)delta_proc / (double)total_delta;
            p->cpu_percent = cpu_pct;
            if (mem_total_kb > 0) p->mem_percent = 100.0 * (double)p->rss_bytes / (double)(mem_total_kb * 1024ULL);
            else p->mem_percent = 0.0;
            /* update prev map */
            prev_map_set(&prev_map, p->pid, p->total_time);
        }

        /* sort */
        qsort(procs, n, sizeof(proc_info_t), cmp_cpu_desc);

        /* render */
        getmaxyx(stdscr, rows, cols);
        erase();
        /* header */
        mvprintw(0,0,"pmon  | q: quit  | processes: %d  | refresh: %ds  | CPU: %.1f%%  Mem: %.1f%%",
                 n, interval, cpu_util_percent, 0.0);
        mvprintw(1,0,"%-6s %-10s %6s %6s %8s  %s", "PID", "USER", "%CPU", "%MEM", "RSS", "CMD");
        int max_show = (topn < n) ? topn : n;
        for (int i=0;i<max_show && 2 + i < rows; ++i) {
            proc_info_t *p = &procs[i];
            /* format RSS in KB/MB */
            unsigned long rss_kb = (unsigned long)(p->rss_bytes / 1024ULL);
            char rss_str[32];
            if (rss_kb >= 1024*1024) snprintf(rss_str,sizeof(rss_str),"%luG", rss_kb/(1024*1024));
            else if (rss_kb >= 1024) snprintf(rss_str,sizeof(rss_str),"%luM", rss_kb/1024);
            else snprintf(rss_str,sizeof(rss_str),"%luk", rss_kb);
            mvprintw(2 + i, 0, "%-6d %-10s %6.1f %6.1f %8s  %.200s",
                     p->pid, p->user, p->cpu_percent, p->mem_percent, rss_str, p->cmd);
        }
        refresh();

        /* store prev totals */
        prev_total_cpu = total_cpu;
        prev_idle = idle;

        /* sleep interval with small granularity to allow key checking */
        for (int t=0;t<interval*10;t++) {
            usleep(100000); /* 0.1s */
            int c = getch();
            if (c == 'q' || c == 'Q') goto finish;
        }
    }

finish:
    /* cleanup */
    free(procs);
    prev_map_free(&prev_map);
    endwin();
    return 0;
}
