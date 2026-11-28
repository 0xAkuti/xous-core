# Tiffin app identity (docs/app-identity.md in the Tiffin repo). Signed at build time with $TIFFIN_DEV_KEY.
# The system permissions replace the old "PID 8 is trusted" rule: without them this console
# loses the USB console, reboot and raw keystore access.
id = io.github.0xakuti.tiffin.dabao-console
version = 1
permissions = host-console,reset,keystore-admin
