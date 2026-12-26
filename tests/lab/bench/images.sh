# What is measured, pinned on 2026-12-25: the newest release of each, its linux/amd64 image.
# shellcheck shell=bash disable=SC2034
WG_EASY_TAG=v15.5.0
WG_EASY=ghcr.io/wg-easy/wg-easy:15.5.0@sha256:709d053b19ecf1deca376e62f6f71c660f2147ed9cdf3175c77177265f0cd291
WGD_TAG=v4.3.5
WGD=ghcr.io/wgdashboard/wgdashboard:v4.3.5@sha256:b51438f333b21efbcf1d1035e83115eb177a41fc0519ddc922e8ef0f5e377db2
WGP_TAG=v2.4.0
WGP=wgportal/wg-portal:v2.4.0@sha256:f1836de7cd7ff9e3223cc3d4269245e084bd516578b116904a82bbc84ac6482e
WGUI_TAG=v0.6.2
WGUI=ngoduykhanh/wireguard-ui:0.6.2@sha256:3721b5602b0eb12cfa43d9f89c3d9250a8386528e95a6caaea6697b60573305f
# The container that the wireguard-ui example puts beside it.
LSIO=linuxserver/wireguard:latest@sha256:48a0c390f3513b3e429557adf99f30b742a9ac65a352521157ff799608ba379f
# Tools, not measured.
CLI=docker:cli@sha256:61fb9836f5a6413aaf22ca93313c6084e1ce054a9ca65d199540a3e689ec3ace
CHROME=chromedp/headless-shell:stable@sha256:7b6ac0a9d719d06dee479f6d97460cee0cb7432194dd544724ea29f375486972
REGISTRY=registry:2@sha256:46faa9a1ae6813194b53921a370f2f4f8c5e1aae228a89bceafef5847a6a3278
