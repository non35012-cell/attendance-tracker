#!/bin/sh
set -eu

SITE_DOMAIN="${SITE_DOMAIN:-}"
LETSENCRYPT_EMAIL="${LETSENCRYPT_EMAIL:-}"
CERTBOT_RETRY_SECONDS="${CERTBOT_RETRY_SECONDS:-86400}"

mkdir -p /var/www/certbot/.well-known/acme-challenge

if [ "${NETWORK_RESTRICTION_ENABLED:-true}" = "false" ]; then
    if [ "${APP_ENV:-production}" = "production" ]; then
        echo "Production requires NETWORK_RESTRICTION_ENABLED=true." >&2
        exit 1
    fi
    printf 'allow all;\n' > /etc/nginx/includes/access-control.conf
else
    if [ -z "${UNIVERSITY_ALLOWED_IPS:-}" ]; then
        echo "UNIVERSITY_ALLOWED_IPS is required when network restriction is enabled." >&2
        exit 1
    fi
    set -f
    allowed_prefixes=$(printf '%s' "$UNIVERSITY_ALLOWED_IPS" | tr ',' ' ')
    : > /etc/nginx/includes/access-control.conf
    allowed_count=0
    for prefix in $allowed_prefixes; do
        case "$prefix" in
            *[!A-Fa-f0-9.:/]*|'')
                echo "UNIVERSITY_ALLOWED_IPS contains an invalid entry." >&2
                exit 1
                ;;
        esac
        printf 'allow %s;\n' "$prefix" >> /etc/nginx/includes/access-control.conf
        allowed_count=$((allowed_count + 1))
    done
    set +f
    if [ "$allowed_count" -eq 0 ]; then
        echo "UNIVERSITY_ALLOWED_IPS must contain at least one IP or CIDR." >&2
        exit 1
    fi
    printf 'deny all;\n' >> /etc/nginx/includes/access-control.conf
fi

if [ -z "$SITE_DOMAIN" ]; then
    cp /etc/nginx/templates/local.conf /etc/nginx/conf.d/default.conf
    exec nginx -g "daemon off;"
fi

case "$SITE_DOMAIN" in
    *[!A-Za-z0-9.-]*|.*|*.)
        echo "SITE_DOMAIN must be a DNS hostname." >&2
        exit 1
        ;;
    *..*)
        echo "SITE_DOMAIN must not contain consecutive dots." >&2
        exit 1
        ;;
esac

render_config() {
    template="$1"
    output="$2"
    sed "s|__SITE_DOMAIN__|$SITE_DOMAIN|g" "$template" > "$output.tmp"
    mv "$output.tmp" "$output"
}

activate_https() {
    render_config /etc/nginx/templates/http-redirect.conf.template /etc/nginx/conf.d/default.conf
    render_config /etc/nginx/templates/https.conf.template /etc/nginx/conf.d/https.conf
    nginx -t
    nginx -s reload
}

request_certificate() {
    set -- certonly --non-interactive --agree-tos --webroot \
        --webroot-path /var/www/certbot --domain "$SITE_DOMAIN"
    if [ -n "$LETSENCRYPT_EMAIL" ]; then
        set -- "$@" --email "$LETSENCRYPT_EMAIL"
    else
        set -- "$@" --register-unsafely-without-email
    fi
    certbot "$@"
}

render_config /etc/nginx/templates/bootstrap.conf.template /etc/nginx/conf.d/default.conf
nginx -g "daemon off;" &
nginx_pid=$!
trap 'kill -TERM "$nginx_pid" 2>/dev/null || true; wait "$nginx_pid"' INT TERM

if [ -f "/etc/letsencrypt/live/$SITE_DOMAIN/fullchain.pem" ] \
    && [ -f "/etc/letsencrypt/live/$SITE_DOMAIN/privkey.pem" ]; then
    activate_https
else
    while kill -0 "$nginx_pid" 2>/dev/null; do
        if request_certificate; then
            activate_https
            break
        fi
        echo "Certificate issuance failed; retrying in ${CERTBOT_RETRY_SECONDS}s." >&2
        sleep "$CERTBOT_RETRY_SECONDS"
    done
fi

(
    while :; do
        sleep 12h
        if ! certbot renew --quiet --deploy-hook "nginx -s reload"; then
            echo "Certificate renewal check failed." >&2
        fi
    done
) &

wait "$nginx_pid"
