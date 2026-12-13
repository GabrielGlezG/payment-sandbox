FROM owasp/modsecurity-crs:nginx

USER root
RUN mkdir -p /var/log/modsecurity && chown -R nginx:nginx /var/log/modsecurity
COPY custom-rules.conf /etc/modsecurity.d/owasp-crs/rules/REQUEST-999-EXCLUSION-RULES-AFTER-CRS.conf
COPY default.conf.template /etc/nginx/templates/conf.d/default.conf.template
