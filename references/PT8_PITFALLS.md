# Известные ловушки Cisco IOS и Packet Tracer 8.0 (автоматически ловятся `validate.py` и чинятся `autofix.py`)

1. **`ENGINE/DHCP_CLIENT/PORT_DATA_MAP`** — если проводной порт хоста остаётся в этой скрытой XML-карте донора, PT 8.0 игнорирует статический IP и сбрасывает хост в APIPA `169.254.x.x`. `pt_build.py` чистит карту автоматически.
2. **`aaa new-model` на `2960-24TT`** — в PT 8.0 ломает локальный вход на коммутаторах 2960. Вместо неё используйте `username admin privilege 15 secret ...` и `login local` на `line vty 0 15`.
3. **`Port-channel` + `switchport mode dynamic`** — если на физических портах задан `dynamic auto/desirable`, а на `Port-channel` указан `switchport mode trunk`, PT переводит порты в `err-disabled`.
4. **Родительский интерфейс сабинтерфейсов** — при настройке `Gi0/0/0.10` обязательно нужен блок `interface Gi0/0/0` с `no shutdown`.
5. **L3-коммутатор `3560-24PS`** — без глобальной команды `ip routing` межвлановая маршрутизация между SVI не работает.
6. **`vlan.dat` + `ENGINE/VLANS`** — PT 8.0 читает VLAN-базу из обоих мест XML; `pt_build.py` синхронизирует оба автоматически.
7. **Опечатка `ipv6 unicast-router`** — правильно: `ipv6 unicast-routing`.
8. **Список VLAN в `native vlan`** — правильно: `switchport trunk allowed vlan 10,20,30`, а `native vlan` принимает только один ID.
9. **EIGRP MD5 ASN** — номер процесса в `ip authentication mode/key-chain eigrp <ASN>` обязан совпадать с `router eigrp <ASN>`.
10. **Быстрая сходимость STP** — `spanning-tree mode rapid-pvst` + `spanning-tree portfast` на клиентских портах позволяют пинговать почти сразу после открытия файла.
11. **SSH RSA-ключи** — генерируются в рантайме PT командой `crypto key generate rsa` (2048 бит) → `wr` → `Ctrl+S`.
12. **Кабели** — Switch↔Switch, Router↔Router и Router↔Host требуют `eCrossOver`; Switch↔Router и Switch↔Host — `eStraightThrough`. `pt_build.py` определяет роли автоматически.
