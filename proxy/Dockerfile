FROM nginx:stable-alpine

RUN apk add --no-cache certbot \
    && rm -f /etc/nginx/conf.d/default.conf \
    && mkdir -p /etc/nginx/includes

COPY limits.conf /etc/nginx/conf.d/00-limits.conf
COPY local.conf /etc/nginx/templates/local.conf
COPY bootstrap.conf.template /etc/nginx/templates/bootstrap.conf.template
COPY http-redirect.conf.template /etc/nginx/templates/http-redirect.conf.template
COPY https.conf.template /etc/nginx/templates/https.conf.template
COPY client-ip.conf /etc/nginx/includes/client-ip.conf
COPY api-proxy.conf /etc/nginx/includes/api-proxy.conf
COPY frontend-proxy.conf /etc/nginx/includes/frontend-proxy.conf
COPY entrypoint.sh /usr/local/bin/entrypoint.sh

RUN chmod 755 /usr/local/bin/entrypoint.sh

EXPOSE 80 443

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
