#if defined(__APPLE__)
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE 1
#endif
#elif !defined(_GNU_SOURCE)
#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE 1
#endif
#include "network.h"

#include <arpa/inet.h>
#include <errno.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>

#if defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
#include <net/if_dl.h>
#define WHOFI_HAS_AF_LINK 1
#elif defined(__linux__)
#include <linux/if_packet.h>
#define WHOFI_HAS_AF_PACKET 1
#endif

#ifdef HAVE_LIBPCAP
#include <pcap.h>
#endif

static InterfaceInfo *find_or_create_iface(InterfaceList *list, const char *name) {
    for (size_t i = 0; i < list->count; i++) {
        if (strcmp(list->items[i].name, name) == 0) {
            return &list->items[i];
        }
    }
    if (list->count >= WHOFI_MAX_INTERFACES) {
        return NULL;
    }
    InterfaceInfo *info = &list->items[list->count++];
    memset(info, 0, sizeof(*info));
    snprintf(info->name, sizeof(info->name), "%s", name);
    return info;
}

void network_probe_capture_capability(InterfaceInfo *iface) {
    if (!iface) return;
    if (!iface->is_up) {
        iface->capture_supported = false;
        snprintf(iface->capture_note, sizeof(iface->capture_note), "Interface is DOWN");
        return;
    }

#ifdef HAVE_LIBPCAP
    char errbuf[PCAP_ERRBUF_SIZE];
    errbuf[0] = '\0';
    pcap_t *handle = pcap_create(iface->name, errbuf);
    if (!handle) {
        iface->capture_supported = false;
        snprintf(iface->capture_note, sizeof(iface->capture_note),
                 "pcap_create failed: %.96s", errbuf[0] ? errbuf : "unknown error");
        return;
    }
    pcap_set_snaplen(handle, 128);
    pcap_set_promisc(handle, 0);
    pcap_set_timeout(handle, 100);
    int rc = pcap_activate(handle);
    if (rc < 0) {
        iface->capture_supported = false;
        const char *msg = pcap_geterr(handle);
        if (rc == PCAP_ERROR_PERM_DENIED) {
            snprintf(iface->capture_note, sizeof(iface->capture_note),
                     "Permission denied (BPF/capture privilege needed; use --simulate)");
        } else if (rc == PCAP_ERROR_NO_SUCH_DEVICE) {
            snprintf(iface->capture_note, sizeof(iface->capture_note), "Device not found for capture");
        } else {
            snprintf(iface->capture_note, sizeof(iface->capture_note),
                     "Unavailable: %.96s", (msg && *msg) ? msg : pcap_statustostr(rc));
        }
    } else {
        iface->capture_supported = true;
        if (rc > 0) {
            snprintf(iface->capture_note, sizeof(iface->capture_note),
                     "Ready (non-promiscuous, note: %s)", pcap_statustostr(rc));
        } else {
            snprintf(iface->capture_note, sizeof(iface->capture_note), "Ready (libpcap, non-promiscuous)");
        }
    }
    pcap_close(handle);
#else
    iface->capture_supported = false;
    snprintf(iface->capture_note, sizeof(iface->capture_note),
             "libpcap not compiled in (Simulation Mode available)");
#endif
}

int network_discover_interfaces(InterfaceList *list, char *errbuf, size_t errlen) {
    if (!list) {
        if (errbuf && errlen) snprintf(errbuf, errlen, "Null interface list");
        return -1;
    }
    memset(list, 0, sizeof(*list));

    struct ifaddrs *ifap = NULL;
    if (getifaddrs(&ifap) != 0) {
        snprintf(errbuf, errlen, "getifaddrs failed: %s", strerror(errno));
        return -1;
    }

    for (struct ifaddrs *ifa = ifap; ifa != NULL; ifa = ifa->ifa_next) {
        if (!ifa->ifa_name) continue;
        InterfaceInfo *info = find_or_create_iface(list, ifa->ifa_name);
        if (!info) continue;

        info->is_up = (ifa->ifa_flags & IFF_UP) != 0;
        info->is_running = (ifa->ifa_flags & IFF_RUNNING) != 0;
        info->is_loopback = (ifa->ifa_flags & IFF_LOOPBACK) != 0;

        if (!ifa->ifa_addr) continue;
        int family = ifa->ifa_addr->sa_family;

        if (family == AF_INET) {
            const struct sockaddr_in *sin = (const struct sockaddr_in *)ifa->ifa_addr;
            if (!info->has_ipv4 && inet_ntop(AF_INET, &sin->sin_addr, info->ipv4, sizeof(info->ipv4))) {
                info->has_ipv4 = true;
            }
            if (ifa->ifa_netmask && !info->has_netmask) {
                const struct sockaddr_in *nm = (const struct sockaddr_in *)ifa->ifa_netmask;
                if (inet_ntop(AF_INET, &nm->sin_addr, info->netmask, sizeof(info->netmask))) {
                    info->has_netmask = true;
                }
            }
        } else if (family == AF_INET6) {
            const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)ifa->ifa_addr;
            if (!info->has_ipv6 && inet_ntop(AF_INET6, &sin6->sin6_addr, info->ipv6, sizeof(info->ipv6))) {
                info->has_ipv6 = true;
            }
        }
#ifdef WHOFI_HAS_AF_LINK
        else if (family == AF_LINK && !info->has_mac) {
            const struct sockaddr_dl *sdl = (const struct sockaddr_dl *)ifa->ifa_addr;
            if (sdl->sdl_alen == 6) {
                const unsigned char *mac = (const unsigned char *)LLADDR(sdl);
                snprintf(info->mac, sizeof(info->mac), "%02x:%02x:%02x:%02x:%02x:%02x",
                         mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
                info->has_mac = true;
            }
        }
#elif defined(WHOFI_HAS_AF_PACKET)
        else if (family == AF_PACKET && !info->has_mac) {
            const struct sockaddr_ll *sll = (const struct sockaddr_ll *)ifa->ifa_addr;
            if (sll->sll_halen == 6) {
                snprintf(info->mac, sizeof(info->mac), "%02x:%02x:%02x:%02x:%02x:%02x",
                         sll->sll_addr[0], sll->sll_addr[1], sll->sll_addr[2],
                         sll->sll_addr[3], sll->sll_addr[4], sll->sll_addr[5]);
                info->has_mac = true;
            }
        }
#endif
    }

    freeifaddrs(ifap);

    for (size_t i = 0; i < list->count; i++) {
        network_probe_capture_capability(&list->items[i]);
    }

    return 0;
}

const InterfaceInfo *network_find_interface(const InterfaceList *list, const char *name) {
    if (!list || !name) return NULL;
    for (size_t i = 0; i < list->count; i++) {
        if (strcmp(list->items[i].name, name) == 0) {
            return &list->items[i];
        }
    }
    return NULL;
}

void network_print_interfaces(const InterfaceList *list) {
    if (!list) return;
    printf("Discovered Network Interfaces (%zu):\n", list->count);
    printf("%-12s %-8s %-17s %-16s %-16s %-32s\n",
           "INTERFACE", "STATUS", "MAC", "IPv4", "NETMASK", "CAPTURE");
    printf("%-12s %-8s %-17s %-16s %-16s %-32s\n",
           "------------", "--------", "-----------------", "----------------", "----------------", "--------------------------------");
    for (size_t i = 0; i < list->count; i++) {
        const InterfaceInfo *ifc = &list->items[i];
        const char *st = ifc->is_up ? (ifc->is_running ? "UP/RUN" : "UP") : "DOWN";
        printf("%-12s %-8s %-17s %-16s %-16s %s\n",
               ifc->name,
               st,
               ifc->has_mac ? ifc->mac : "-",
               ifc->has_ipv4 ? ifc->ipv4 : "-",
               ifc->has_netmask ? ifc->netmask : "-",
               ifc->capture_note);
        if (ifc->has_ipv6) {
            printf("  IPv6: %s\n", ifc->ipv6);
        }
    }
    printf("\nNote: Live packet capture only observes traffic reaching the chosen interface.\n");
    printf("      Use `--simulate <scenario>` to run safely without capture privileges.\n");
}
