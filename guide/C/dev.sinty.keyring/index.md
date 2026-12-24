---
title: Keyring
description: The encrypted store for the passwords your apps save.
---

Apps, websites and online accounts save their passwords and keys in the keyring. It is encrypted with a passphrase and opens when you sign in.

## The first time

If there is no keyring yet, a window asks you to choose a passphrase and to confirm it. Use your login password so the keyring opens together with your session.

## When an app asks for it

The **Unlock Keyring** window appears when an app needs a saved password and the keyring is locked. Enter the passphrase and choose **Unlock**, or **Cancel** to refuse. The app then asks you for the password it needed.

## See and change what is stored

Open [Passwords](help:dev.sinty.passwords/index) to look at every item, copy a password, lock the keyring by hand or create another one.

> There is no way to recover a forgotten passphrase. Delete the keyring in Passwords and create a new one: apps ask you to sign in again.
