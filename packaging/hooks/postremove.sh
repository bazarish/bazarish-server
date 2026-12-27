reloadUnits
if [ "$1" = purge ]; then
    forgetRemoved "$DPKG_MAINTSCRIPT_PACKAGE"
fi
