case "$1" in
    abort-*) exit 0 ;;
esac
addServiceUser
if [ ! -d /etc/bazarish ]; then
    install -d -o root -g bazarish -m 0770 /etc/bazarish
fi
if [ ! -d /var/lib/bazarish ]; then
    install -d -o bazarish -g bazarish /var/lib/bazarish
fi
