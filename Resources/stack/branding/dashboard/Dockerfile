# Pingfence XDR dashboard: the official Wazuh dashboard image with its name and artwork replaced.
# Modified from Wazuh (Copyright (C) 2015 Wazuh, Inc., GPLv2). All changes are made by patch.js.
ARG VERSION
FROM wazuh/wazuh-dashboard:${VERSION}
COPY --chown=wazuh-dashboard:wazuh-dashboard . /tmp/branding
RUN /usr/share/wazuh-dashboard/node/bin/node --expose-internals /tmp/branding/patch.js && rm -rf /tmp/branding
LABEL org.opencontainers.image.title="Pingfence XDR Dashboard" org.opencontainers.image.licenses="GPL-2.0"
