# The oracle's build and run image, and burrow's: Ubuntu 24.04 by digest (clang and
# lld for the release tier). The image fetches nothing: it is built with no network.
# Every .deb it installs is one of ci/oracle-inputs.lock's, by its size and SHA512 from
# Ubuntu's signed Packages indexes; tools/oracle-image has ci/oracle-inputs fetch them
# into ci/inputs/debs/ first (the Actions cache, the archive's pool, Launchpad's
# librarian, or the snapshot archive) and then holds the image's packages to
# ci/packages.txt, the set the last cold build of the earlier recipe installed.
FROM docker.io/library/ubuntu:24.04@sha256:534baea6a22c03a63003dbc8dbe78fe34bc0d7e595d9a9dc9834884ff530eb55
COPY inputs/debs/ /pins/debs/
RUN set -eu; \
    apt-get update; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends --allow-downgrades /pins/debs/*.deb; \
    rm -rf /var/lib/apt/lists/* /pins; \
    dpkg-query -W -f '${Package} ${Version}\n' > /oracle-packages.txt
# sshd's privilege separation wants its user and an empty root-owned dir.
RUN useradd -r -d /var/empty -s /usr/sbin/nologin sshd && mkdir -p -m 755 /var/empty
# The rows' login: an account with an empty password, which the rows' sshd
# admits through RFC 4252's `none` method only where a row allows it.
RUN useradd -m -s /bin/sh burrowtest && passwd -d burrowtest
ENV LC_ALL=C
WORKDIR /work/burrow
