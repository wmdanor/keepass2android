#!/usr/bin/env bash
# Environment setup for building and testing Keepass2Android on Linux.
if [[ -d "$HOME/.dotnet" ]]; then
    export DOTNET_ROOT="$HOME/.dotnet"
    case ":$PATH:" in
        *":$HOME/.dotnet:"*) ;;
        *) export PATH="$HOME/.dotnet:$PATH" ;;
    esac
fi

if [[ -d "$HOME/.local/bin" ]]; then
    case ":$PATH:" in
        *":$HOME/.local/bin:"*) ;;
        *) export PATH="$HOME/.local/bin:$PATH" ;;
    esac
fi

export ANDROID_SDK_ROOT="${ANDROID_SDK_ROOT:-/opt/android-sdk}"
export ANDROID_HOME="${ANDROID_HOME:-$ANDROID_SDK_ROOT}"

if [[ -z "${ANDROID_NDK_ROOT:-}" ]]; then
    if [[ -d "$ANDROID_SDK_ROOT/ndk/28.2.13676358" ]]; then
        export ANDROID_NDK_ROOT="$ANDROID_SDK_ROOT/ndk/28.2.13676358"
    elif [[ -d "$ANDROID_SDK_ROOT/ndk" ]]; then
        latest_ndk="$(ls -1 "$ANDROID_SDK_ROOT/ndk" | sort -V | tail -n 1)"
        if [[ -n "$latest_ndk" ]]; then
            export ANDROID_NDK_ROOT="$ANDROID_SDK_ROOT/ndk/$latest_ndk"
        fi
    fi
fi

if [[ -d "/usr/lib/jvm/java-17-openjdk-amd64" ]]; then
    export JAVA_HOME="/usr/lib/jvm/java-17-openjdk-amd64"
    export PATH="$JAVA_HOME/bin:$PATH"
fi
