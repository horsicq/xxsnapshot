/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* Exclude and noise patterns, and the built-in noise lists. */
#include "xxsnap_internal.h"

#include <stdlib.h>
#include <string.h>

/* Built-in noise: state that changes on an idle system and says nothing about
 * what a program did. Applied at compare time only (snapshots stay complete),
 * listed in every report header, and switched off with --no-noise. */
static const char g_noise_windows[] =
    "# paging, hibernation and crash-dump files\n"
    "files:?:\\pagefile.sys\n"
    "files:?:\\hiberfil.sys\n"
    "files:?:\\swapfile.sys\n"
    "files:?:\\DumpStack.log.tmp\n"
    "files:?:\\System Volume Information\n"
    "# registry hives and their logs (their content is the registry provider)\n"
    "files:?:\\Windows\\System32\\config\\*\n"
    "files:?:\\Windows\\System32\\config\\TxR\n"
    "files:?:\\Windows\\System32\\config\\RegBack\n"
    "files:?:\\Windows\\System32\\config\\systemprofile\\NTUSER.DAT*\n"
    "files:?:\\Windows\\System32\\config\\systemprofile\\ntuser.dat*\n"
    "files:?:\\Users\\*\\NTUSER.DAT*\n"
    "files:?:\\Users\\*\\ntuser.dat*\n"
    "files:?:\\Users\\*\\AppData\\Local\\Microsoft\\Windows\\UsrClass.dat*\n"
    "files:?:\\Windows\\ServiceProfiles\\*\\NTUSER.DAT*\n"
    "files:?:\\Windows\\ServiceProfiles\\*\\ntuser.dat*\n"
    "files:?:\\Windows\\appcompat\\Programs\\Amcache.hve*\n"
    "files:?:\\Windows\\bootstat.dat\n"
    "# logs, telemetry, caches and indexes that churn on their own\n"
    "files:?:\\Windows\\Prefetch\n"
    "files:?:\\Windows\\System32\\winevt\\Logs\n"
    "files:?:\\Windows\\System32\\LogFiles\n"
    "files:?:\\Windows\\System32\\sru\n"
    "files:?:\\Windows\\System32\\wdi\n"
    "files:?:\\Windows\\System32\\Tasks\\Microsoft\\Windows\\UpdateOrchestrator\n"
    "files:?:\\Windows\\SoftwareDistribution\\DataStore\n"
    "files:?:\\Windows\\SoftwareDistribution\\Download\n"
    "files:?:\\Windows\\SoftwareDistribution\\ReportingEvents.log\n"
    "files:?:\\Windows\\Logs\n"
    "files:?:\\Windows\\ServiceState\n"
    "files:?:\\Windows\\ServiceProfiles\\**\\DeliveryOptimization\n"
    "files:?:\\Windows\\ServiceProfiles\\NetworkService\\AppData\\Local\\Microsoft\\Windows\\DeliveryOptimization\n"
    "files:?:\\ProgramData\\Microsoft\\Windows Defender\\Scans\n"
    "files:?:\\ProgramData\\Microsoft\\Windows Defender\\Support\n"
    "files:?:\\ProgramData\\Microsoft\\Windows Defender\\Network Inspection System\n"
    "files:?:\\ProgramData\\Microsoft\\Search\\Data\n"
    "files:?:\\ProgramData\\Microsoft\\Diagnosis\n"
    "files:?:\\ProgramData\\Microsoft\\Windows\\WER\n"
    "files:?:\\ProgramData\\USOPrivate\n"
    "files:?:\\ProgramData\\USOShared\\Logs\n"
    "files:?:\\Users\\*\\AppData\\Local\\Microsoft\\Windows\\Explorer\\thumbcache_*\n"
    "files:?:\\Users\\*\\AppData\\Local\\Microsoft\\Windows\\Explorer\\iconcache_*\n"
    "files:?:\\Users\\*\\AppData\\Local\\Microsoft\\Windows\\WebCache\n"
    "files:?:\\Users\\*\\AppData\\Local\\Microsoft\\Windows\\Notifications\n"
    "files:?:\\Users\\*\\AppData\\Local\\ConnectedDevicesPlatform\n"
    "files:?:\\Users\\*\\AppData\\Local\\Packages\\*\\AC\\INetCache\n"
    "files:?:\\Users\\*\\AppData\\Local\\Packages\\*\\LocalState\\DeviceSearchCache\n"
    "files:?:\\Users\\*\\AppData\\Local\\Microsoft\\Windows\\INetCache\n"
    "files:?:\\Users\\*\\AppData\\Local\\D3DSCache\n"
    "files:?:\\Users\\*\\AppData\\Local\\Microsoft\\Edge\\User Data\n"
    "files:?:\\Users\\*\\AppData\\Local\\Google\\Chrome\\User Data\n"
    "files:?:\\Users\\*\\AppData\\Roaming\\Microsoft\\Windows\\Recent\n"
    "files:?:\\$Recycle.Bin\\*\\$I*\n"
    "# registry state that changes while idle\n"
    "registry:HKLM\\SYSTEM\\*ControlSet*\\Services\\bam\\State\\UserSettings\\**\n"
    "registry:HKLM\\SYSTEM\\*ControlSet*\\Control\\DeviceClasses\\**\\Control\n"
    "registry:HKLM\\SYSTEM\\*ControlSet*\\Services\\Tcpip\\Parameters\\Interfaces\\*\\Lease*\n"
    "registry:HKLM\\SYSTEM\\*ControlSet*\\Services\\Tcpip\\Parameters\\Interfaces\\*\\T1\n"
    "registry:HKLM\\SYSTEM\\*ControlSet*\\Services\\Tcpip\\Parameters\\Interfaces\\*\\T2\n"
    "registry:HKLM\\SYSTEM\\*ControlSet*\\Control\\Session Manager\\Memory Management\\PrefetchParameters\n"
    "registry:HKLM\\SYSTEM\\*ControlSet*\\Services\\W32Time\\SecureTimeLimits\\**\n"
    "registry:HKLM\\SYSTEM\\*ControlSet*\\Control\\Nsi\\**\n"
    "registry:HKLM\\SYSTEM\\*ControlSet*\\Services\\NlaSvc\\Parameters\\Internet\\**\n"
    "registry:HKLM\\SYSTEM\\*ControlSet*\\Control\\Power\\**\n"
    "registry:HKLM\\SYSTEM\\*ControlSet*\\Enum\\**\\Properties\\**\n"
    "registry:HKLM\\SYSTEM\\*ControlSet*\\Services\\SharedAccess\\Epoch\n"
    "registry:HKLM\\SYSTEM\\*ControlSet*\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\RestrictedServices\\**\n"
    "registry:HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\**\n"
    "registry:HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Notifications\\Data\n"
    "registry:HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Diagnostics\\**\n"
    "registry:HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\**\n"
    "registry:HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Reliability\\**\n"
    "registry:HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Volatile*\n"
    "registry:HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Superfetch\\**\n"
    "registry:HKLM\\SOFTWARE\\Microsoft\\Windows Search\\**\n"
    "registry:HKLM\\SOFTWARE\\Microsoft\\Dfrg\\**\n"
    "registry:HKLM\\SOFTWARE\\Microsoft\\SecurityManager\\**\n"
    "registry:HKLM\\SOFTWARE\\Microsoft\\Cryptography\\RNG\\Seed\n"
    "registry:HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\LogonUI\\**\n"
    "registry:HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\CloudStore\\**\n"
    "registry:HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Store\\**\n"
    "registry:HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\UFH\\**\n"
    "registry:HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\PushNotifications\\**\n"
    "registry:HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Group Policy\\**\n"
    "registry:HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tasks\\*\\DynamicInfo\n"
    "registry:HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Schedule\\Handshake\\**\n"
    "registry:HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\SoftwareProtectionPlatform\\**\n"
    "registry:HKLM\\SOFTWARE\\Microsoft\\WindowsUpdate\\**\n"
    "registry:HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\BITS\\**\n"
    "registry:HKLM\\SOFTWARE\\Microsoft\\Tracing\\**\n"
    "# the DRIVERS hive is loaded on demand and unloaded again\n"
    "registry:HKLM\\DRIVERS\n"
    "registry:HKLM\\SYSTEM\\*ControlSet*\\Control\\hivelist\\**\n"
    "registry:HKLM\\SAM\\SAM\\Domains\\Account\\Users\\*\\F\n"
    "registry:HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\VFUProvider\\**\n"
    "registry:HKLM\\SYSTEM\\Software\\Microsoft\\TIP\\**\n"
    "registry:HKU\\*_Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppModel\\SystemAppData\\**\n"
    "registry:HKU\\*\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist\\**\n"
    "registry:HKU\\*\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\SessionInfo\\**\n"
    "registry:HKU\\*\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\FeatureUsage\\**\n"
    "registry:HKU\\*\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentDocs\\**\n"
    "registry:HKU\\*\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\ComDlg32\\**\n"
    "registry:HKU\\*\\Software\\Microsoft\\Windows\\CurrentVersion\\CloudStore\\**\n"
    "registry:HKU\\*\\Software\\Microsoft\\Windows\\CurrentVersion\\PushNotifications\\**\n"
    "registry:HKU\\*\\Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\**\n"
    "registry:HKU\\*\\Software\\Microsoft\\Windows\\CurrentVersion\\Search\\**\n"
    "registry:HKU\\*\\Software\\Microsoft\\Windows\\CurrentVersion\\Notifications\\**\n"
    "registry:HKU\\*\\Software\\Microsoft\\Windows\\Shell\\BagMRU\\**\n"
    "registry:HKU\\*\\Software\\Microsoft\\Windows\\Shell\\Bags\\**\n"
    "registry:HKU\\*_Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\**\n"
    "registry:HKU\\*_Classes\\Local Settings\\MuiCache\\**\n"
    "registry:HKU\\*\\Software\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Compatibility Assistant\\**\n"
    "registry:HKU\\*\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\**\n"
    "registry:HKU\\*\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU\n"
    "registry:HKU\\*\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\TypedPaths\n"
    "registry:HKU\\*\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StreamMRU\n"
    "registry:HKU\\*\\Software\\Classes\\Local Settings\\**\n"
    "# short-lived kernel objects\n"
    "objects:\\Sessions\\*\\BaseNamedObjects\\SM0:*\n"
    "objects:\\BaseNamedObjects\\SM0:*\n"
    "objects:\\Sessions\\*\\BaseNamedObjects\\*WilStaging_*\n"
    "objects:\\Sessions\\*\\BaseNamedObjects\\*WilError_*\n"
    "objects:\\BaseNamedObjects\\*WilStaging_*\n"
    "objects:\\BaseNamedObjects\\*WilError_*\n"
    "objects:\\RPC Control\\OLE*\n"
    "objects:\\RPC Control\\LRPC-*\n"
    "objects:\\RPC Control\\*-*-*-*-*\n"
    "objects:\\Sessions\\*\\AppContainerNamedObjects\\**\n"
    "# MSYS/Cygwin runtimes create per-process objects\n"
    "objects:\\BaseNamedObjects\\msys-*\\cygpid.*\n"
    "objects:\\BaseNamedObjects\\msys-*\\winpid.*\n"
    "objects:\\BaseNamedObjects\\cygwin1S*\\cygpid.*\n"
    "objects:\\BaseNamedObjects\\cygwin1S*\\winpid.*\n"
    "objects:\\Sessions\\*\\BaseNamedObjects\\msys-*\\cygpid.*\n"
    "objects:\\Sessions\\*\\BaseNamedObjects\\msys-*\\winpid.*\n"
    "objects:\\Sessions\\*\\BaseNamedObjects\\cygwin1S*\\cygpid.*\n"
    "objects:\\Sessions\\*\\BaseNamedObjects\\cygwin1S*\\winpid.*\n";

static const char g_noise_linux[] =
    "files:/proc\n"
    "files:/sys\n"
    "files:/dev\n"
    "files:/run\n"
    "files:/tmp/.X11-unix\n"
    "files:/var/log/journal\n"
    "files:/var/log/*.log\n"
    "files:/var/log/wtmp\n"
    "files:/var/log/btmp\n"
    "files:/var/log/lastlog\n"
    "files:/var/lib/systemd/random-seed\n"
    "files:/var/lib/systemd/timers\n"
    "files:/var/lib/logrotate/**\n"
    "files:/var/cache/**\n"
    "files:/var/tmp/systemd-private-*\n"
    "files:/tmp/systemd-private-*\n"
    "files:/home/*/.cache\n"
    "files:/root/.cache\n"
    "files:/home/*/.local/share/recently-used.xbel\n";

static const char g_noise_macos[] =
    "files:/dev\n"
    "files:/private/var/vm\n"
    "files:/private/var/log\n"
    "files:/private/var/db/diagnostics\n"
    "files:/private/var/db/uuidtext\n"
    "files:/private/var/folders\n"
    "files:/System/Volumes/Data/private/var/vm\n"
    "files:/System/Volumes/Data/private/var/log\n"
    "files:/System/Volumes/Data/private/var/db/diagnostics\n"
    "files:/System/Volumes/Data/private/var/db/uuidtext\n"
    "files:/System/Volumes/Data/private/var/folders\n"
    "files:/System/Volumes/Data/.Spotlight-V100\n"
    "files:/System/Volumes/Data/.fseventsd\n"
    "files:/.Spotlight-V100\n"
    "files:/.fseventsd\n"
    "files:/Users/*/Library/Caches\n"
    "files:/System/Volumes/Data/Users/*/Library/Caches\n"
    "files:/Library/Caches\n"
    "files:/System/Volumes/Data/Library/Caches\n";

const char *xxsnap_default_noise(const char *os)
{
    if (!os) return "";
    if (!strcmp(os, "Windows")) return g_noise_windows;
    if (!strcmp(os, "Linux")) return g_noise_linux;
    if (!strcmp(os, "macOS")) return g_noise_macos;
    return "";
}

void xxsnap_patterns_free(xxsnap_patterns *p)
{
    size_t i;
    for (i = 0; i < p->count; ++i) free(p->items[i]);
    free(p->items);
    free(p->providers);
    free(p->lit_start);
    free(p->lit_len);
    memset(p, 0, sizeof(*p));
}

bool xxsnap_patterns_add(xxsnap_patterns *p, const char *line)
{
    const char *colon;
    char name[32];
    uint32_t provider;
    size_t n, len;
    if (!line) return false;
    while (*line == ' ' || *line == '\t') ++line;
    len = strlen(line);
    while (len && (line[len - 1] == '\r' || line[len - 1] == ' ' || line[len - 1] == '\t')) --len;
    if (!len || line[0] == '#') return true;
    colon = memchr(line, ':', len);
    if (!colon) return false;
    n = (size_t)(colon - line);
    if (n == 0 || n >= sizeof(name)) return false;
    memcpy(name, line, n);
    name[n] = 0;
    provider = xxsnap_provider_from_name(name);
    if (!provider) return false;
    if (colon + 1 >= line + len) return false;
    if (p->count == p->capacity) {
        size_t ncap = p->capacity ? p->capacity * 2 : 64;
        char **items = (char **)realloc(p->items, ncap * sizeof(char *));
        uint32_t *providers;
        uint16_t *ls, *ll;
        if (!items) return false;
        p->items = items;
        providers = (uint32_t *)realloc(p->providers, ncap * sizeof(uint32_t));
        if (!providers) return false;
        p->providers = providers;
        ls = (uint16_t *)realloc(p->lit_start, ncap * sizeof(uint16_t));
        if (!ls) return false;
        p->lit_start = ls;
        ll = (uint16_t *)realloc(p->lit_len, ncap * sizeof(uint16_t));
        if (!ll) return false;
        p->lit_len = ll;
        p->capacity = ncap;
    }
    p->items[p->count] = xxsnap_strndup(colon + 1, (size_t)(line + len - colon - 1));
    if (!p->items[p->count]) return false;
    {
        const char *s = p->items[p->count];
        size_t a = 0, b;
        while (s[a] == '?' && a < 8) ++a;
        for (b = a; s[b] && s[b] != '*' && s[b] != '?' && b - a < 60000; ++b) {
        }
        p->lit_start[p->count] = (uint16_t)a;
        p->lit_len[p->count] = (uint16_t)(b - a);
    }
    p->providers[p->count++] = provider;
    return true;
}

static int fold(int c)
{
    return (c >= 'A' && c <= 'Z') ? c + 32 : c;
}

/* The pattern's first literal run follows a prefix of '?' characters, whose
 * byte length in the path can differ from their length in the pattern. */
static bool literal_ok(const xxsnap_patterns *p, size_t i, const char *path, size_t n, bool ci, bool backslash_separator)
{
    size_t a = p->lit_start[i], len = p->lit_len[i], k, at = 0;
    const char *lit = p->items[i] + a;
    for (k = 0; k < a; ++k) {
        if (at == n || path[at] == '/' || (backslash_separator && path[at] == '\\')) return false;
        at += xxsnap_utf8_unit_size(path + at, n - at);
    }
    if (!ci && len > n - at) return false;
    for (k = 0; k < len;) {
        int x, y;
        if (at == n) return false;
        x = (unsigned char)lit[k]; y = (unsigned char)path[at];
        if (ci && (x >= 0x80 || y >= 0x80)) {
            uint32_t a_folded, b_folded;
            size_t an = xxsnap_utf8_folded_unit(lit + k, len - k, &a_folded);
            size_t bn = xxsnap_utf8_folded_unit(path + at, n - at, &b_folded);
            if (a_folded != b_folded) return false;
            k += an;
            at += bn;
            continue;
        }
        if (ci) {
            x = fold(x);
            y = fold(y);
        }
        if (backslash_separator) {
            if (x == '/') x = '\\';
            if (y == '/') y = '\\';
        }
        if (x != y) return false;
        ++k;
        ++at;
    }
    return true;
}

bool xxsnap_patterns_add_lines(xxsnap_patterns *p, const char *text)
{
    const char *line = text;
    bool ok = true;
    if (!text) return true;
    while (*line) {
        const char *end = strchr(line, '\n');
        size_t n = end ? (size_t)(end - line) : strlen(line);
        char *one = xxsnap_strndup(line, n);
        if (!one) return false;
        if (!xxsnap_patterns_add(p, one)) ok = false;
        free(one);
        if (!end) break;
        line = end + 1;
    }
    return ok;
}

bool xxsnap_patterns_match(const xxsnap_patterns *p, uint32_t provider, const char *path, bool case_insensitive, char files_separator)
{
    size_t i, n = strlen(path);
    char separator = provider == XXSNAP_PROVIDER_FILES ? files_separator : '\\';
    for (i = 0; i < p->count; ++i)
        if (p->providers[i] == provider && literal_ok(p, i, path, n, case_insensitive, separator != '/') &&
            xxsnap_glob_match_path(p->items[i], path, case_insensitive, separator)) return true;
    return false;
}

char *xxsnap_patterns_join(const xxsnap_patterns *p)
{
    xxsnap_sb sb;
    size_t i;
    xxsnap_sb_init(&sb);
    for (i = 0; i < p->count; ++i) {
        if (i) xxsnap_sb_putc(&sb, '\n');
        xxsnap_sb_printf(&sb, "%s:%s", xxsnap_provider_name(p->providers[i]), p->items[i]);
    }
    return xxsnap_sb_take(&sb);
}
