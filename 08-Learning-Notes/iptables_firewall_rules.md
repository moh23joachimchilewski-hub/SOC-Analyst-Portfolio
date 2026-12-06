# Podstawy reguł firewalla (iptables) - notatki z nauki

Notatki z ćwiczeń z regułami firewalla. Reguł nie testowałem na działającym firewallu, to nauka teorii i składni. Cel: lepiej rozumieć logi firewalla, które czytam w pracy SOC.

## Jak działa firewall

- Reguły są sprawdzane **od góry do dołu**.
- **Pierwsza pasująca reguła wygrywa**, dalsze nie są sprawdzane.
- Na końcu zwykle stoi domyślne **deny** (wszystko, co nie jest wprost dozwolone, jest blokowane).
- Reguły szczegółowe (allow) idą na górę, ogólne deny na dół.

Reguła składa się z: źródła (IP/sieć), celu (IP/sieć), protokołu, portu i akcji (allow/deny/drop), często też logowania.

## Przykłady reguł

| # | Source | Destination | -p (protokół/port) | -j (allow/deny/log/reject) | Po co |
|---|--------|-----|---------------|-------|-------|
| 1 | LAN `192.168.10.0/24` | Internet | TCP 80, 443 | allow | Pracownicy mogą przeglądać internet |
| 2 | Internet | Serwer WWW `10.0.0.10` (DMZ) | TCP 443 | allow | Publiczny dostęp do strony |
| 3 | Dowolne | Serwer bazy danych `10.0.1.5` | TCP 3306 | deny + log | Baza nie jest dostępna z zewnątrz |
| 4 | Admin `192.168.10.50` | Serwery `10.0.0.0/24` | TCP 22 | allow | SSH tylko z komputera administratora |
| 5 | Dowolne | Dowolne | dowolny | deny + log | Reguła domyślna na końcu |

## Składnia iptables

```
iptables -A <ŁAŃCUCH> -s <źródło> -d <cel> -p <protokół> --dport <port> -j <AKCJA>
```

- `-A` dodaje regułę na końcu łańcucha
- Łańcuchy: `INPUT` (ruch do tej maszyny), `FORWARD` (ruch przechodzący przez nią), `OUTPUT` (ruch wychodzący)
- `-s` źródło, `-d` cel (IP albo sieć, np. `/24`)
- `--dport` port docelowy
- `-j` akcja: `ACCEPT`, `DROP`, `REJECT`, `LOG`

## Ćwiczenie 1: SMB z LAN do serwera plików

Tylko pracownicy z LAN `192.168.20.0/24` mogą łączyć się z serwerem plików `10.0.5.20` po SMB (TCP 445):

```
iptables -A FORWARD -s 192.168.20.0/24 -d 10.0.5.20 -p tcp --dport 445 -j ACCEPT
```

Połączenie potrzebuje też reguły dla ruchu powrotnego, bo bez niej przy domyślnym DROP odpowiedzi serwera nie wrócą:

```
iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
```

## Ćwiczenie 2: SSH tylko z jednego adresu

Serwer `10.0.0.5`, dostęp przez SSH tylko z komputera administratora `192.168.1.10`:

```
iptables -A INPUT -s 192.168.1.10 -d 10.0.0.5 -p tcp --dport 22 -j ACCEPT
iptables -A INPUT -d 10.0.0.5 -p tcp --dport 22 -j DROP
```

Kolejność ma znaczenie. Gdyby `DROP` stał na górze, zablokowałby także administratora, a `ACCEPT` nigdy by się nie wykonał.

## Ćwiczenie 3: SMTP tylko z adresów prywatnych (z logowaniem)

Serwer pocztowy `10.0.0.25`, SMTP na TCP 25. Dostęp tylko z trzech zakresów prywatnych, reszta jest logowana i odrzucana:

```
iptables -A INPUT -s 192.168.0.0/16 -d 10.0.0.25 -p tcp --dport 25 -j ACCEPT
iptables -A INPUT -s 172.16.0.0/12 -d 10.0.0.25 -p tcp --dport 25 -j ACCEPT
iptables -A INPUT -s 10.0.0.0/8 -d 10.0.0.25 -p tcp --dport 25 -j ACCEPT
iptables -A INPUT -d 10.0.0.25 -p tcp --dport 25 -j LOG --log-prefix "SMTP-DROP: "
iptables -A INPUT -d 10.0.0.25 -p tcp --dport 25 -j DROP
```

- `LOG` nie kończy przetwarzania, więc pakiet jest zalogowany, a potem odrzucony przez następną regułę.
- `--log-prefix` pozwala łatwo filtrować te wpisy w logach (np. w Wazuhu).
- Porty 587 i 465 (SMTP z uwierzytelnieniem) to osobne reguły, jeśli serwer ich używa.

## DROP a REJECT

- **DROP** odrzuca pakiet po cichu. Nadawca nie dostaje odpowiedzi, widzi timeout.
- **REJECT** odrzuca pakiet i wysyła odpowiedź (TCP RST albo ICMP "port unreachable"), więc nadawca widzi "connection refused".

Zastosowanie: DROP od strony internetu (atakujący nie wie, czy host istnieje), REJECT w sieci wewnętrznej (użytkownik od razu widzi odmowę). Timeout przy DROP nie dowodzi, że to firewall, bo tak samo wygląda wyłączony host.

## Nazwy akcji w różnych systemach

| System | Akcje |
|--------|-------|
| iptables | `ACCEPT`, `DROP`, `REJECT` (`LOG` jako osobna) |
| FortiGate | `accept`, `deny` (odpowiada DROP) |
| Palo Alto | `allow`, `deny`, `drop`, `reset-client/server/both` |
| Cisco ASA / ACL | `permit`, `deny` |
| Windows Firewall | `Allow`, `Block` |
| pfSense | `Pass`, `Block` (drop), `Reject` |

Nie ma jednego standardu. W logach ta sama akcja może mieć różne nazwy, więc przy pisaniu reguł Sigma lub Wazuh trzeba sprawdzić, jakiej nazwy używa dane źródło.

## Co to znaczy dla SOC

- Dużo wpisów DROP z jednego źródła na różne porty to typowy sygnał **skanowania portów**.
- Wpisy `deny` z logowaniem (np. prefiks `SMTP-DROP:`) to dobre źródło do wykrywania prób dostępu do usług, które nie powinny być widoczne z zewnątrz.
- Przy analizie alertu zawsze sprawdzam, czy ruch został zablokowany (`deny`/`drop`), czy przepuszczony (`accept`/`allow`), bo to zmienia ocenę ryzyka.
