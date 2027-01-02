# The look-up test of a released command-line binary (#543): a distribution
# and a glibc that are not those of the build image, where one host name comes
# from a module of the C library and from nowhere else. check.sh builds it.
FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09 AS module
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev
COPY nss_xkeytest.c /src/
ARG XKEYTEST_NAME
ARG XKEYTEST_ADDRESS
RUN gcc -std=gnu11 -Wall -Wextra -Werror -O2 -shared -fPIC \
      -DXKEYTEST_NAME="\"${XKEYTEST_NAME:?}\"" -DXKEYTEST_ADDRESS="\"${XKEYTEST_ADDRESS:?}\"" \
      -Wl,-soname,libnss_xkeytest.so.2 -o /src/libnss_xkeytest.so.2 /src/nss_xkeytest.c

FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09
COPY --from=module /src/libnss_xkeytest.so.2 /usr/local/lib/
RUN ldconfig && printf 'passwd: files\ngroup: files\nhosts: files xkeytest\n' >/etc/nsswitch.conf
ENV HOME=/tmp
USER nobody
