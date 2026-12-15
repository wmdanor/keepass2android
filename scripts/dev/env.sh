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

if [[ -z "${ANDROID_SDK_ROOT:-}" ]]; then
    for candidate in "${ANDROID_HOME:-}" "$HOME/Android/Sdk" "/opt/android-sdk" "/usr/local/lib/android/sdk"; do
        if [[ -n "$candidate" && -d "$candidate" ]]; then
            export ANDROID_SDK_ROOT="$candidate"
            break
        fi
    done
    export ANDROID_SDK_ROOT="${ANDROID_SDK_ROOT:-/opt/android-sdk}"
fi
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
if [[ -n "${ANDROID_NDK_ROOT:-}" ]]; then
    export ANDROID_NDK_HOME="${ANDROID_NDK_HOME:-$ANDROID_NDK_ROOT}"
fi

if [[ -z "${JAVA_HOME:-}" || ! -d "${JAVA_HOME:-}" || "$JAVA_HOME" != *17* ]]; then
    for jdk in "/usr/lib/jvm/java-17-openjdk-amd64" "/usr/lib/jvm/java-17-openjdk" "/usr/lib/jvm/temurin-17-jdk-amd64"; do
        if [[ -d "$jdk" ]]; then
            export JAVA_HOME="$jdk"
            break
        fi
    done
fi

if [[ -n "${JAVA_HOME:-}" && -d "$JAVA_HOME/bin" ]]; then
    case ":$PATH:" in
        "$JAVA_HOME/bin:"*|*":$JAVA_HOME/bin:"*) ;;
        *) export PATH="$JAVA_HOME/bin:$PATH" ;;
    esac
fi
