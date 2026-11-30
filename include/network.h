#ifndef WHOFI_NETWORK_H
#define WHOFI_NETWORK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <netinet/in.h>
#endif

#define WHOFI_MAX_INTERFACES 64
#define WHOFI_MAC_STR_LEN 18
#define WHOFI_IF_NOTE_LEN 128

typedef struct {
    char name[64];
    char ipv4[INET_ADDRSTRLEN];
    char netmask[INET_ADDRSTRLEN];
    char ipv6[INET6_ADDRSTRLEN];
    char mac[WHOFI_MAC_STR_LEN];
    bool has_ipv4;
    bool has_netmask;
    bool has_ipv6;
    bool has_mac;
    bool is_up;
    bool is_running;
    bool is_loopback;
    bool capture_supported;
    char capture_note[WHOFI_IF_NOTE_LEN];
} InterfaceInfo;

typedef struct {
    InterfaceInfo items[WHOFI_MAX_INTERFACES];
    size_t count;
} InterfaceList;

/**
 * Discover available network interfaces using POSIX getifaddrs() and OS-specific
 * link-layer inspection (AF_LINK on macOS/BSD, AF_PACKET on Linux).
 * Returns 0 on success, -1 on failure.
 */
int network_discover_interfaces(InterfaceList *list, char *errbuf, size_t errlen);

/**
 * Find an interface by exact name. Returns pointer inside list or NULL.
 */
const InterfaceInfo *network_find_interface(const InterfaceList *list, const char *name);

/**
 * Probe whether live packet capture appears available on the given interface.
 */
void network_probe_capture_capability(InterfaceInfo *iface);

/**
 * Print discovered interfaces in a readable table.
 */
void network_print_interfaces(const InterfaceList *list);

#endif /* WHOFI_NETWORK_H */
