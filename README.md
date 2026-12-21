<div align="center">

# 🛡️ ArmorPass

### Modern password hashing toolkit for Node.js — zero dependencies, batteries included.

[![npm version](https://img.shields.io/npm/v/armorpass.svg?style=flat-square)](https://www.npmjs.com/package/armorpass)
[![npm downloads](https://img.shields.io/npm/dm/armorpass.svg?style=flat-square)](https://www.npmjs.com/package/armorpass)
[![license](https://img.shields.io/npm/l/armorpass.svg?style=flat-square)](./LICENSE)
[![node](https://img.shields.io/node/v/armorpass.svg?style=flat-square)](https://nodejs.org)
[![tests](https://img.shields.io/badge/tests-14%20passing-brightgreen?style=flat-square)](#-testing)
[![zero deps](https://img.shields.io/badge/dependencies-0-brightgreen?style=flat-square)](package.json)

**Hash passwords with scrypt, PBKDF2, or Argon2id. Verify bcrypt hashes. Migrate silently. Score strength. Detect breaches. Encrypt data. All in one package.**

[Install](#-install) · [Quick Start](#-quick-start) · [Features](#-features) · [API](#-api-reference) · [Migration](#-migrating-from-bcrypt) · [Testing](#-testing)

</div>

---

## ✨ Why ArmorPass?

`bcrypt` was great in 1999. It's 2026. ArmorPass gives you everything a modern password system needs **without pulling in 12 dependencies or breaking your existing bcrypt hashes**.

| Feature | bcrypt | bcryptjs | Argon2 | **ArmorPass** |
|---|:-:|:-:|:-:|:-:|
| Zero runtime dependencies | ✅ | ✅ | ❌ | ✅ |
| Modern algorithm (scrypt) | ❌ | ❌ | ✅ | ✅ |
| Multiple algorithms | ❌ | ❌ | ❌ | ✅ |
| Optional Argon2id | ❌ | ❌ | ✅ | ✅ |
| Pepper support | ❌ | ❌ | ❌ | ✅ |
| Auto rehash detection | ❌ | ❌ | ❌ | ✅ |
| **Verify legacy bcrypt hashes** | ✅ | ✅ | ❌ | ✅ |
| **Silent migration from bcrypt** | ❌ | ❌ | ❌ | ✅ |
| Password strength scoring | ❌ | ❌ | ❌ | ✅ |
| Breach detection (HIBP) | ❌ | ❌ | ❌ | ✅ |
| Secure tokens & AES encryption | ❌ | ❌ | ❌ | ✅ |
| 72-byte truncation bug | ⚠️ | ⚠️ | ✅ | ✅ Fixed |
| Sync + async API | ✅ | ✅ | ❌ | ✅ |
| TypeScript types | ✅ | ✅ | ✅ | ✅ |

---

## 📦 Install

```bash
npm install armorpass