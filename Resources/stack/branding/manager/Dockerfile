# Pingfence XDR server: the official Wazuh manager image with alert descriptions and the API title renamed.
# Modified from Wazuh (Copyright (C) 2015 Wazuh, Inc., GPLv2). Rule IDs, groups and file names are unchanged,
# and so are the "aud" values the API uses to check its login tokens.
ARG VERSION
FROM wazuh/wazuh-manager:${VERSION}
RUN set -e; cd /var/ossec; \
    grep -liE '<description>.*wazuh' ruleset/rules/*.xml | grep -v osquery > /tmp/files; test -s /tmp/files; \
    xargs sed -i -E '/<description>/s/\bwazuh\b/Pingfence XDR/gI' < /tmp/files; \
    spec=$(ls framework/python/lib/python3*/site-packages/api/spec/spec.yaml); \
    grep -q "^  title: 'Wazuh API REST'" "$spec"; \
    sed -i "s/^  title: 'Wazuh API REST'/  title: 'Pingfence XDR API REST'/" "$spec"; \
    rm /tmp/files
LABEL org.opencontainers.image.title="Pingfence XDR Server" org.opencontainers.image.licenses="GPL-2.0"
