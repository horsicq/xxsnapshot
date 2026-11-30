/* Copyright (c) 2026 hors<horsicq@gmail.com>. SPDX-License-Identifier: MIT */
/* Provider stubs for POSIX systems without a dedicated implementation. */
#include "../xxsnap_internal.h"

#if !defined(_WIN32) && !defined(__linux__) && !defined(__APPLE__)

bool xxsnap_processes_available(void)
{
    return false;
}
xxsnap_status xxsnap_processes_capture(xxsnap_cap *cap)
{
    (void)cap;
    return XXSNAP_UNSUPPORTED;
}
bool xxsnap_services_available(void)
{
    return false;
}
xxsnap_status xxsnap_services_capture(xxsnap_cap *cap)
{
    (void)cap;
    return XXSNAP_UNSUPPORTED;
}
bool xxsnap_drivers_available(void)
{
    return false;
}
xxsnap_status xxsnap_drivers_capture(xxsnap_cap *cap)
{
    (void)cap;
    return XXSNAP_UNSUPPORTED;
}

#endif
