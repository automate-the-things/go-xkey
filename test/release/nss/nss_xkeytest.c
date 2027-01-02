/*
 * A name-service module that knows one host name (#543). The image of the
 * look-up test has it in nsswitch.conf, and the name is in neither DNS nor
 * /etc/hosts there, so only a program that looks names up through the C
 * library of the image finds it.
 *
 * glibc's getaddrinfo calls gethostbyname2_r once per address family when a
 * module has no gethostbyname4_r.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <nss.h>
#include <stdint.h>
#include <string.h>
#include <strings.h>

#ifndef XKEYTEST_NAME
#error "XKEYTEST_NAME: the host name this module knows"
#endif
#ifndef XKEYTEST_ADDRESS
#error "XKEYTEST_ADDRESS: its IPv4 address"
#endif

/* What the answer points to; it lies in the buffer of the caller. */
struct answer {
	struct in_addr address;
	char *addresses[2];
	char *aliases[1];
	char name[sizeof(XKEYTEST_NAME)];
};

enum nss_status _nss_xkeytest_gethostbyname2_r(const char *name, int family,
					       struct hostent *host,
					       char *buffer, size_t size,
					       int *error, int *host_error)
{
	size_t skip = -(uintptr_t)buffer % _Alignof(struct answer);
	struct answer *answer;

	if (strcasecmp(name, XKEYTEST_NAME) != 0) {
		*error = ENOENT;
		*host_error = HOST_NOT_FOUND;
		return NSS_STATUS_NOTFOUND;
	}
	if (family != AF_INET) {
		*error = ENOENT;
		*host_error = NO_DATA;
		return NSS_STATUS_NOTFOUND;
	}
	if (size < skip + sizeof(*answer)) {
		*error = ERANGE;
		*host_error = NETDB_INTERNAL;
		return NSS_STATUS_TRYAGAIN;
	}

	answer = (struct answer *)(buffer + skip);
	if (inet_pton(AF_INET, XKEYTEST_ADDRESS, &answer->address) != 1) {
		*error = EINVAL;
		*host_error = NO_RECOVERY;
		return NSS_STATUS_UNAVAIL;
	}
	memcpy(answer->name, XKEYTEST_NAME, sizeof(answer->name));
	answer->addresses[0] = (char *)&answer->address;
	answer->addresses[1] = NULL;
	answer->aliases[0] = NULL;

	host->h_name = answer->name;
	host->h_aliases = answer->aliases;
	host->h_addrtype = AF_INET;
	host->h_length = sizeof(answer->address);
	host->h_addr_list = answer->addresses;
	*host_error = NETDB_SUCCESS;
	return NSS_STATUS_SUCCESS;
}
