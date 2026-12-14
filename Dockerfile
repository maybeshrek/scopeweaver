# syntax=docker/dockerfile:1
# Build the frontend and binary from this checkout; no published image is required.
FROM --platform=$BUILDPLATFORM node:22-bookworm-slim AS frontend
WORKDIR /src/web
COPY web/package*.json ./
RUN npm ci
COPY web/ ./
COPY locale/definitions.json /src/locale/definitions.json
RUN npm run build:static

FROM --platform=$BUILDPLATFORM golang:1.26.3-bookworm AS backend
ARG TARGETOS=linux
ARG TARGETARCH
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
COPY third_party/norma/ ./third_party/norma/
RUN go mod download
COPY . .
COPY --from=frontend /src/web/out/ ./server/webui/dist/
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -tags embedui -trimpath \
    -ldflags "-s -w -X main.version=${VERSION}" -o /scopeweaver ./cmd/scopeweaver

FROM python:3.12-slim-bookworm
# Runtime tools and Node 20 for Playwright. Browser installation occurs at build time.
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates ripgrep curl wget vim git jq unzip \
      dnsutils iputils-ping netcat-openbsd inetutils-telnet whois nmap \
    && curl -fsSL https://deb.nodesource.com/setup_20.x | bash - \
    && apt-get install -y --no-install-recommends nodejs \
    && rm -rf /var/lib/apt/lists/*
RUN npm install -g @playwright/mcp@latest @playwright/cli@latest playwright@latest \
    && playwright-cli --help \
    && playwright install --with-deps chromium \
    && rm -rf /var/lib/apt/lists/*

# ---------------------------------------------------------------------------
# Internal-pentest toolchain. The stock image ships only
# nmap/curl/dnsutils/whois/nc — no AD, ADCS, relay, service or DB tooling, so
# agents hit "command not found" past port scanning. This layer adds the real
# capability: AD/Kerberos/LDAP, ADCS (ESC1-ESC16), NTLM relay, SMB/WinRM/RDP,
# SSH/FTP/SMTP/IMAP, MSSQL/MySQL/PostgreSQL/Redis/Oracle, VNC, pivoting.
# Disable for a minimal image: --build-arg PENTEST_TOOLCHAIN=0
# ---------------------------------------------------------------------------
ARG PENTEST_TOOLCHAIN=1
ARG GO_VERSION=1.26.12

# OS packages, installed one-by-one so a package renamed upstream cannot break
# the whole build (it warns instead).
RUN if [ "$PENTEST_TOOLCHAIN" = "1" ]; then \
      export DEBIAN_FRONTEND=noninteractive; \
      echo 'krb5-config krb5-config/default_realm string LOCAL' | debconf-set-selections; \
      apt-get update; \
      for p in \
        openssh-client sshpass lftp swaks \
        ldap-utils krb5-user samba-common-bin smbclient freetds-bin \
        default-mysql-client postgresql-client redis-tools \
        openssl xxd socat proxychains4 tcpdump masscan arp-scan hydra \
        gobuster whatweb sqlmap xmlstarlet ruby-full build-essential \
        libreadline-dev libncurses-dev p7zip-full nfs-common \
        libldap2-dev libsasl2-dev libkrb5-dev \
        snmp onesixtyone ipmitool open-iscsi rsync fping nbtscan tftp-hpa \
        hashcat john crunch cewl medusa ncrack patator \
        smbmap redis-server kcat \
        ntpsec-ntpdate net-tools \
      ; do apt-get install -y --no-install-recommends "$p" || echo "WARN: apt package $p not installed"; done; \
      rm -rf /var/lib/apt/lists/*; \
    fi

# Python tooling (AD, ADCS, relay, DB clients, VNC).
#
# Upstream traps handled here:
#  * NetExec (nxc) is no longer on PyPI — it installs from git.
#  * some helpers pin an ancient impacket (0.10.0), which drops the impacket-*
#    console scripts and breaks certipy; impacket is therefore force-upgraded
#    after the loop. The loop then symlinks Foo.py -> impacket-Foo, because some
#    impacket builds (including the dev snapshot NetExec pulls in) ship only the
#    .py scripts while skills and wrappers reference impacket-Foo.
# * certipy-ad hard-pins cryptography~=42.0.8 while the current pyOpenSSL /
#   service-identity / autobahn releases require cryptography>=50. Left alone,
#   pip produces a stack where vncdotool and bloodhound-ce-python die on import
#   (lib.GEN_EMAIL / cryptography.hazmat.asn1). Fix: let the modern trio win and
#   reinstall certipy with --no-deps (its other deps are already present). Its
#   crypto paths were verified afterwards: certipy parses a PKCS#12 and reads
#   certificate identities.
# * donpapi and dploot must be upgraded together: a lone donpapi pulls a dploot
#   whose dploot.lib.smb module moved, which breaks `donpapi --help` outright.
RUN if [ "$PENTEST_TOOLCHAIN" = "1" ]; then \
      for p in \
        impacket ldap3 dnspython certipy-ad bloodyad ldapdomaindump \
        pywerview paramiko pymssql pymysql psycopg2-binary \
        redis oracledb requests rich pyOpenSSL \
        vncdotool mitm6 coercer wafw00f ssh-audit bloodhound-ce \
        aioquic pyyaml openpyxl passlib python-ldap \
        lsassy pypykatz donpapi ldeep dnsrecon droopescan adidnsdump gpp-decrypt \
        sshuttle pymongo python-memcached \
        git+https://github.com/Pennyw0rth/NetExec \
      ; do pip install --no-cache-dir "$p" || echo "WARN: pip package $p failed"; done; \
      pip install --no-cache-dir -U donpapi dploot || echo "WARN: donpapi/dploot pair failed"; \
      pip install --no-cache-dir -U 'impacket>=0.13' || echo "WARN: impacket upgrade failed"; \
      pip install --no-cache-dir -U cryptography pyOpenSSL service-identity autobahn \
        || echo "WARN: crypto stack upgrade failed"; \
      pip install --no-cache-dir --no-deps --force-reinstall certipy-ad \
        || echo "WARN: certipy reinstall failed"; \
      for s in GetUserSPNs GetNPUsers secretsdump mssqlclient psexec wmiexec \
               smbexec smbclient ntlmrelayx samrdump rpcdump GetADUsers \
               findDelegation addcomputer ticketer goldenPac ; do \
        if [ -f "/usr/local/bin/$s.py" ] && [ ! -e "/usr/local/bin/impacket-$s" ]; then \
          ln -sf "/usr/local/bin/$s.py" "/usr/local/bin/impacket-$s"; \
        fi; \
      done; \
    fi

# Go tooling: fetch Go directly, because Debian's golang is too old for nuclei v3.
RUN if [ "$PENTEST_TOOLCHAIN" = "1" ]; then \
      arch=$(dpkg --print-architecture); \
      curl -fsSL "https://go.dev/dl/go${GO_VERSION}.linux-${arch}.tar.gz" -o /tmp/go.tgz \
        && tar -C /usr/local -xzf /tmp/go.tgz && rm -f /tmp/go.tgz \
        && export PATH="$PATH:/usr/local/go/bin" GOBIN=/usr/local/bin GOFLAGS=-mod=mod \
        && for t in \
             github.com/ropnop/kerbrute@latest \
             github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest \
             github.com/ffuf/ffuf/v2@latest \
             github.com/jpillora/chisel@latest \
             github.com/OJ/gobuster/v3@latest \
             github.com/nicocha30/ligolo-ng/cmd/proxy@latest \
             github.com/nicocha30/ligolo-ng/cmd/agent@latest \
           ; do \
               ok=0; \
               for attempt in 1 2 3; do \
                 if go install "$t"; then ok=1; break; fi; \
                 echo "WARN: go install $t attempt $attempt failed, retrying"; sleep 5; \
               done; \
               [ "$ok" = "1" ] || echo "WARN: go install $t failed"; \
             done; \
      [ -x /usr/local/bin/proxy ] && mv /usr/local/bin/proxy /usr/local/bin/ligolo-proxy || true; \
      [ -x /usr/local/bin/agent ] && mv /usr/local/bin/agent /usr/local/bin/ligolo-agent || true; \
      rm -rf /root/go /usr/local/go /root/.cache/go-build; \
    fi

# Ruby tooling: WinRM shell.
RUN if [ "$PENTEST_TOOLCHAIN" = "1" ]; then \
      gem install --no-document evil-winrm || echo "WARN: evil-winrm gem failed"; \
      gem install --no-document wpscan || echo "WARN: wpscan gem failed"; \
    fi

# Standalone scripts that are not on PyPI/apt (Responder, enum4linux-ng,
# windapsearch, odat). Each clone is independent, so one dead repo cannot
# break the image.
RUN if [ "$PENTEST_TOOLCHAIN" = "1" ]; then \
      clone() { git clone --depth 1 "$1" "$2" || echo "WARN: clone $1 failed"; }; \
      clone https://github.com/lgandx/Responder /opt/Responder \
        && ln -sf /opt/Responder/Responder.py /usr/local/bin/responder; \
      clone https://github.com/cddmp/enum4linux-ng /opt/enum4linux-ng \
        && ln -sf /opt/enum4linux-ng/enum4linux-ng.py /usr/local/bin/enum4linux-ng; \
      clone https://github.com/ropnop/windapsearch /opt/windapsearch \
        && ln -sf /opt/windapsearch/windapsearch.py /usr/local/bin/windapsearch; \
      clone https://github.com/quentinhardy/odat /opt/odat \
        && printf '#!/bin/sh\nexec python3 /opt/odat/odat.py "$@"\n' > /usr/local/bin/odat \
        && chmod +x /usr/local/bin/odat; \
      chmod +x /opt/*/*.py 2>/dev/null; \
    fi

# Smoke-check that the critical binaries actually landed. It warns instead of
# failing, because a flaky upstream release should not block the build — but a
# wall of WARN lines in `docker compose build --progress=plain` is the signal
# that this layer did not install what the skills expect.
RUN if [ "$PENTEST_TOOLCHAIN" = "1" ]; then \
      for b in nxc impacket-GetUserSPNs impacket-secretsdump certipy kerbrute nuclei chisel evil-winrm \
               ldapsearch smbclient kinit redis-cli psql mysql tsql socat \
               snmpwalk onesixtyone ipmitool iscsiadm rsync hashcat john \
               ligolo-proxy ligolo-agent smbmap wpscan lsassy pypykatz donpapi ldeep \
               adidnsdump gpp-decrypt kcat; do \
        command -v "$b" >/dev/null || echo "WARN: missing $b"; \
      done; \
    fi

WORKDIR /app
COPY --from=backend /scopeweaver /app/scopeweaver
# The supervisor forwards SIGTERM and restarts after a self-update.
COPY start.sh /app/start.sh
RUN chmod +x /app/scopeweaver /app/start.sh
COPY skills/ /app/skills/
COPY scripts/verify-toolkit.sh /app/verify-toolkit.sh
RUN chmod +x /app/verify-toolkit.sh
COPY LICENSE /app/LICENSE
COPY THIRD_PARTY_NOTICES.txt /app/THIRD_PARTY_NOTICES.txt
VOLUME ["/app/data"]
EXPOSE 8787 8788
ENTRYPOINT ["/app/start.sh"]
CMD ["-addr", ":8787", "-proxy", ":8788"]
