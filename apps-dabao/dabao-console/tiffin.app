# Tiffin app identity (docs/app-identity.md in the Tiffin repo). Signed at build time with $TIFFIN_DEV_KEY.
# Its system permissions give it the USB console, reboot, raw keystore access and the BIO cores and pins.
id = io.github.0xakuti.tiffin.dabao-console
version = 1
permissions = host-console,reset,keystore-admin,io
# RAM it may hold beyond its code and data: heap, stacks (Tiffin docs/ram.md)
ram = 192K
