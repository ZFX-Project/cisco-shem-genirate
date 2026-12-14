# Формат IR JSON (`spec.json`) и модели `assets/donor.pkt`

## Структура `spec.json`

```json
{
  "meta": {
    "title": "Практическая работа №3",
    "variant": 18
  },
  "devices": [
    {
      "name": "HQ",
      "model": "ISR4331",
      "x": 300, "y": 120,
      "config": [
        "hostname HQ",
        "ipv6 unicast-routing",
        "interface GigabitEthernet0/0/0",
        " no shutdown",
        "interface GigabitEthernet0/0/0.100",
        " encapsulation dot1Q 100",
        " ip address 192.168.18.254 255.255.255.0",
        " ipv6 address 2001:db8:18:100::1/64"
      ]
    },
    {
      "name": "SW1",
      "model": "2960-24TT",
      "x": 300, "y": 300,
      "vlans": [{"id": 100, "name": "LAN"}],
      "config": [
        "hostname SW1",
        "spanning-tree mode rapid-pvst",
        "interface GigabitEthernet0/1",
        " switchport mode trunk",
        " switchport trunk allowed vlan 100",
        "interface FastEthernet0/1",
        " switchport mode access",
        " switchport access vlan 100",
        " spanning-tree portfast"
      ]
    },
    {
      "name": "PC1",
      "model": "PC-PT",
      "x": 300, "y": 480,
      "ip": "192.168.18.10",
      "mask": "255.255.255.0",
      "gateway": "192.168.18.254",
      "dns": "192.168.18.254",
      "ipv6_auto": true
    },
    {
      "name": "PC-DHCP",
      "model": "Laptop-PT",
      "dhcp": true
    },
    {
      "name": "SRV1",
      "model": "Server-PT",
      "ip": "192.168.18.200",
      "mask": "255.255.255.0",
      "gateway": "192.168.18.254",
      "services": {
        "http": true,
        "dns": {"enabled": true, "records": [{"name": "corp.local", "ip": "192.168.18.200"}]}
      }
    }
  ],
  "links": [
    {"from": "HQ", "from_port": "GigabitEthernet0/0/0", "to": "SW1", "to_port": "GigabitEthernet0/1"},
    {"from": "SW1", "from_port": "FastEthernet0/1", "to": "PC1", "to_port": "FastEthernet0"}
  ]
}
```

## Главные модели `assets/donor.pkt` и точные имена портов

| Модель (`model`) | Роль | Порты |
|---|---|---|
| `ISR4331` | Роутер | `GigabitEthernet0/0/0`, `GigabitEthernet0/0/1`, `GigabitEthernet0/0/2` |
| `ISR4321` | Роутер | `GigabitEthernet0/0/0`, `GigabitEthernet0/0/1` |
| `2911` | Роутер | `GigabitEthernet0/0`, `GigabitEthernet0/1`, `GigabitEthernet0/2` |
| `1941` | Роутер | `GigabitEthernet0/0`, `GigabitEthernet0/1` |
| `2960-24TT` | Коммутатор L2 | `FastEthernet0/1`..`FastEthernet0/24`, `GigabitEthernet0/1`, `GigabitEthernet0/2` |
| `3560-24PS` | Коммутатор L3 | `FastEthernet0/1`..`FastEthernet0/24`, `GigabitEthernet0/1`, `GigabitEthernet0/2` |
| `3650-24PS` | Коммутатор L3 | `GigabitEthernet1/0/1`..`GigabitEthernet1/0/24` |
| `PC-PT` / `Laptop-PT` / `Server-PT` / `Printer-PT` | Конечный узел | `FastEthernet0` |
| `AccessPoint-PT` | Точка доступа | `Port 0` (подключается медным кабелем к коммутатору!) |
| `SMARTPHONE-PT` / `TabletPC-PT` | Wi-Fi клиент | Беспроводной (через `"ssid"`, БЕЗ `links`!) |
| `Cloud-PT` | Облако / WAN | `Ethernet6` (медный порт) |
| `5506-X` / `5505` | Межсетевой экран ASA | `GigabitEthernet1/1`.. / `Ethernet0/0`.. |
