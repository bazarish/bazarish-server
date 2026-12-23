if isRemoval "$1" && [ "$(initSystem)" = openrc ]; then
    stopService bazarish-front
fi
