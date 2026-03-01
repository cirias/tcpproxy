

## Create docker context for accessing the remove docker daemon

```
export CONTEXT_NAME="<CONTEXT_NAME>"
docker context create $CONTEXT_NAME --docker host=ssh://<username>@<hostname_or_ip>
```

## Generate the cert for HTTPS

Follow this doc to install the cert first.

https://eff-certbot.readthedocs.io/en/latest/install.html#alternative-1-docker

```
docker --context $CONTEXT_NAME run -it --rm --name certbot \
  -v "/etc/letsencrypt:/etc/letsencrypt" \
  -v "/var/lib/letsencrypt:/var/lib/letsencrypt" \
  -p 80:80 \
  certbot/certbot certonly
```


```
docker --context $CONTEXT_NAME compose ls

export TPROXY_DOMAIN=<https site domain>
export TPROXY_SECRET=<secret>

docker --context $CONTEXT_NAME compose -f docker/server/docker-compose.yaml up -d
```
