# Tiffin app identity (docs/app-identity.md in the Tiffin repo). Signed at build time with $TIFFIN_DEV_KEY.
# A demo attacker (docs/malicious-app.md): it asks only for what any app may have.
id = io.github.0xakuti.tiffin.evil
version = 1
permissions = keys,usb-frames,storage
# RAM it may hold beyond its code and data: heap, stacks (Tiffin docs/ram.md)
ram = 256K
