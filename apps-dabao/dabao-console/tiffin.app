# Tiffin app identity (docs/app-identity.md in the Tiffin repo). Signed at build time with $TIFFIN_DEV_KEY.
# Its system permissions give it the USB console, reboot and raw keystore access.
id = io.github.0xakuti.tiffin.dabao-console
version = 1
permissions = host-console,reset,keystore-admin
# the most RAM it holds (Tiffin docs/ram.md)
ram = 192K
