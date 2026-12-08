# Builds libhev-socks5-tunnel.so from the pinned checkout fetched by scripts/fetch-hev.sh
LOCAL_PATH := $(call my-dir)
include $(LOCAL_PATH)/hev-socks5-tunnel/Android.mk
