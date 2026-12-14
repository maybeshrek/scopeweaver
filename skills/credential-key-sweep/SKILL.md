---
name: "credential-key-sweep"
description: "Систематический перебор всех доступных входов с точки опоры: инвентаризация кредов/ключей, свип их по всем достижимым хостам/сервисам (матрица доступа), охота за SSH-ключами на каждом скомпрометированном хосте…"
---
# Перебор доступных входов + охота за ключами + Linux LPE

Главный принцип: после каждого нового креда/ключа **заново** пересвипывать всю матрицу, а на каждой
новой машине — искать чужие ключи и привилегии. Именно так найден ключ `mikoshiay` в `/root/.ssh`
на Confluence и получен root на 14 хостах, когда «стандартные» AD-векторы (Kerberoast/ADCS) упёрлись.

## 1. Инвентаризация кредов и ключей (откуда брать)

- Память/отчёты: таблицы кредов, заметки сессий.
- Менеджеры паролей на хостах (Passwork/Keepass): БД + ключ шифрования рядом → расшифровать.
- Git/репо/terraform state: `password_plaintext`, `private_key`, `id_rsa`, `*.pem`, cloud-init user-data.
- **На каждом скомпрометированном хосте**: `/root/.ssh/*`, `/home/*/.ssh/*`, `authorized_keys`
  (там лежат ЧУЖИЕ приватные ключи других админов — брать и пробовать на всех), `.bash_history`,
  `.dbshell`, `.my.cnf`, `.pgpass`, конфиги сервисов.
- **Дамп памяти виртуалок (vCenter/ESXi)**: `vim-cmd vmsvc/snapshot.create <vmid> name 0 1`
  (последний флаг `1` = с памятью) → скачать `.vmem` → `grep -a -iE "password|secret|totp|login" file.vmem`.
  Из RAM-дампа вытаскиваются пароли и TOTP-сиды, которых нет ни в одном конфиге. Кейс Dodo: креды
  `dodotool/nNnJ57sT6v` + TOTP-сид из 2 ГБ `.vmem`. После — `snapshot.remove`, чтобы не оставить следов.

## 2. Инвентаризация хостов и сервисов

- Все достижимые IP/подсети + какие порты открыты (SSH 22, RDP 3389, SMB 445, WinRM 5985, 5432, 6379…).
- Строить матрицу: **строки = креды/ключи, столбцы = хосты/сервисы, ячейка = результат (root? NOPASSWD? нет)**.

## 3. Свип (автоматизация)

- SSH: paramiko-хелпер по списку хостов `--user/--password/--key`, команды `id; whoami; sudo -n -l`.
- SMB/WinRM: `nxc smb/winrm <ip> -u user -p pass` / `-k --use-kcache` (Kerberos).
- Ключ к нескольким хостам: перебирать `--key` по всему списку; пароль — по всему списку.
- **Один найденный пароль = свип по ВСЕМ классам сервисов**, не только SSH/SMB: мониторинг (Zabbix API),
  гипервизоры (vCenter/ESXi SSH+API), веб-админки, БД. Кейс Dodo: один пароль подрядчика `Ask020713!`
  из GitHub-markdown открыл Zabbix + SSH (3 VM) + vCenter + ESXi (×2) одновременно.
- Результат — таблица доступа (кред → хосты → привилегии), пример:

| Кред | Хосты | Root |
|---|---|---|
| user1 (key) | .4 .15 .25 .41 .62 | sudo NOPASSWD на части хостов |
| user2 (key) | .4 .5 .87 .97 | sudo NOPASSWD везде |

## 4. Linux LPE через CVE ядра (когда root недоступен)

Полная методология класса «Dirty-family» (zero-copy / page-cache, примитив write в read-only) —
отдельный скилл **`linux-dirty-family-lpe`** (Dirty COW / Dirty Pipe / Copy Fail / Dirty Frag /
Fragnesia / GRO Frag / DirtyDecrypt + ветка io_uring). Здесь — короткий triage:

1. `uname -r` + `/proc/config.gz` (`CONFIG_XFRM_ESPINTCP`, `CONFIG_AF_ALG`, `CONFIG_RXKAD`…).
2. `sysctl kernel.unprivileged_userns_clone` + AppArmor `kernel.apparmor_restrict_unprivileged_userns`.
3. Сопоставить версию + CONFIG с таблицей CVE → выбрать PoC (`v12-security/pocs`).
4. Гигиена: **статическая сборка** (`gcc -static`), доставка **из base64 в память** (AV не флагает ELF).
5. Не-ядренные fallback: PwnKit (CVE-2021-4034, `which pkexec`), SUID/SGID, capabilities.

## 5. Что фиксировать в отчёте

- Матрицу доступа целиком (кред → хосты → root) — это сам по себе «обзор всех входов».
- Источник каждого ключа (где найден, чей он — показывает плохую гигиену: общий ключ админа в /root/.ssh).
- LPE по каждому хосту (CVE, условие, результат).
