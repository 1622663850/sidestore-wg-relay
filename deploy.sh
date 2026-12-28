#!/bin/sh
# Only this directory's sidestore-wg-relay project. No host network commands.
set -eu
umask 077
unset CDPATH COMPOSE_FILE COMPOSE_PROJECT_NAME COMPOSE_PROFILES WG_BIND_IP WG_PORT WG_RELAY_IMAGE
cd -P "$(dirname "$0")"
fail() { printf '%s\n' "$*" >&2; exit 1; }
compose() { docker compose -f ./compose.yaml -p sidestore-wg-relay "$@" </dev/null; }
relay() { compose exec -T loopback python3 /app/relay.py "$@"; }

case "$*" in
    -h|--help|'')
        echo '部署用 sh deploy.sh 入口域名或IPv4，查询用 sh deploy.sh status。默认从 GHCR 拉取，存在对应离线包时优先导入，指定 --build 可从源码构建。'
        exit 0 ;;
esac
mode=registry
if [ "$1" = --build ]; then mode=source; shift; fi
[ "$#" -eq 1 ] || fail '用法为 sh deploy.sh [--build] 入口域名或IPv4。自定义 UDP 端口请用 .env 中的 WG_PORT。'
[ -f compose.yaml ] || fail '缺少同目录的 compose.yaml'
docker compose version >/dev/null || fail '需要 Docker Compose v2.20 或更高版本'
if [ "$1" = status ] && [ "$mode" = registry ]; then relay status; exit 0; fi
case "$1" in
    -*|*[!A-Za-z0-9.-]*|.*|*.|*..*|*.-*|*-.*|*-|localhost) fail '域名或 IPv4 格式错误，不要加协议或端口' ;;
    *.*) ;;
    *) fail '请填写手机可达的域名或 IPv4' ;;
esac
[ ! -L ./secrets ] && [ ! -L ./secrets/wg ] || fail '拒绝使用指向外部的密钥目录链接'
case "$(docker version --format '{{.Server.Os}}/{{.Server.Arch}}')" in
    linux/amd64) arch=amd64 ;;
    linux/arm64) arch=arm64 ;;
    *) fail '支持 Linux amd64 和 arm64，请确认 Docker 服务端架构。' ;;
esac
tag=sidestore-wg-relay:1.0.0
file=sidestore-wg-relay-1.0.0-linux-$arch.tar.gz
if [ "$mode" = source ]; then
    export WG_RELAY_IMAGE="$tag-source"
elif [ -f "$file" ]; then
    mode=offline
    export WG_RELAY_IMAGE="$tag"
fi
image_id() { docker image inspect "$tag" --format '{{.Id}}' 2>/dev/null || true; }
compose config -q
existing=$(docker ps -aq --filter label=com.docker.compose.project=sidestore-wg-relay)
for cid in $existing; do
    origin=$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project.working_dir"}}' "$cid")
    [ "$origin" = "$(pwd -P)" ] || fail '已有同名项目来自另一目录，拒绝接管。'
done
if [ "$mode" = offline ]; then
    [ -f images.txt ] || fail '缺少镜像校验清单 images.txt'
    row=$(awk -v a="$arch" '$1==a {print $2, $3, $4, $5}' images.txt)
    [ -n "$row" ] || fail '镜像清单没有此架构'
    checksum=$(printf '%s\n' "$row" | cut -d' ' -f1)
    if [ -z "$(image_id)" ]; then
        printf '%s  %s\n' "$checksum" "$file" | sha256sum -c - || fail '镜像校验失败，未导入'
        docker load -i "$file"
    fi
    id=$(image_id)
    case " $row " in
        *" $id "*) [ -n "$id" ] || fail '导入镜像失败' ;;
        *) fail '同名镜像与发布清单不一致，拒绝覆盖或运行。' ;;
    esac
elif [ "$mode" = source ]; then
    [ -f Dockerfile ] && [ -f relay.py ] || fail '源码构建需要完整的仓库。'
    docker build -t "$WG_RELAY_IMAGE" .
else
    compose pull loopback || fail '拉取失败，请检查 GHCR 连通性和 .env 中的镜像引用。未切换运行中的容器。'
fi
if ! compose up -d --no-build --pull never --wait --wait-timeout 100; then
    compose logs --tail=10 loopback >&2 || true
    fail '启动未就绪。请检查 UDP 端口、WireGuard、nftables 和 secrets 目录权限。'
fi
relay client "$1"
printf '%s\n' '已启动单容器。手机设置见 docs/SHADOWROCKET.md，查看状态用 sh deploy.sh status。'
