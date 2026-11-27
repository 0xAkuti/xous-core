# Bao app identity (docs/app-identity.md in the Bao repo). Signed at build time with $BAO_DEV_KEY.
# The system permissions replace the old "PID 8 is trusted" rule: without them this console
# loses the USB console, reboot and raw keystore access.
id = org.bao.dabao-console
version = 1
permissions = host-console,reset,keystore-admin
