# Detekcja uruchomienia Mimikatza (process_creation) - Sigma Rule

Reguła Sigma wykrywająca uruchomienie **Mimikatza** na podstawie metadanych pliku (oryginalna nazwa pliku, nazwa obrazu) oraz typowej składni modułów (`moduł::polecenie`) w wierszu poleceń. Napisana i przetestowana lokalnie w Visual Studio Code, zwalidowana przez `sigma-cli` i skonwertowana na zapytania Splunk (CIM) i Elastic (EQL).

## Kontekst

Mimikatz to narzędzie do zrzucania poświadczeń z pamięci Windows (hasła, hashe NTLM, bilety Kerberos). Używa się go m.in. do odczytu pamięci `lsass.exe` (`sekurlsa::logonpasswords`) i do ataku DCSync (`lsadump::dcsync`). MITRE: **T1003.001 (OS Credential Dumping: LSASS Memory)** oraz **T1003.006 (DCSync)**, taktyka **Credential Access**.

Reguła opiera się na kategorii `process_creation`, czyli na tworzeniu procesu:
- **Sysmon Event ID 1** - ma pełne metadane (`OriginalFileName`, hash, wiersz poleceń),
- **Security Event ID 4688** ("A new process has been created") - wymaga włączonego logowania wiersza poleceń; bez metadanych pliku, więc działa tylko część warunków (nazwa obrazu i wiersz poleceń).

Dwie niezależne ścieżki wykrycia dają odporność na prosty detection evasion:
- po **metadanych** wykryje też przemianowany plik (np. `a.exe`), bo `OriginalFileName` zostaje `mimikatz.exe`,
- po **wierszu poleceń** wykryje użycie modułów nawet wtedy, gdy plik ma inną nazwę.

## Reguła (YAML)

```yaml
title: Mimikatz Execution
id: c5edb33a-93ad-4fb0-8957-215267887804
status: experimental
description: |
    Wykrywa uruchomienie Mimikatz na podstawie danych pliku (nazwa pliku, opis)
    lub typowej dla Mimikatz składni modułów (moduł::polecenie) w wierszu poleceń.
    Działa na podstawie Sysmon ID 1 oraz na zdarzeniu event ID 4688 "A new process had been created"
references:
    - https://attack.mitre.org/versions/v17/software/S0002/
author: Joachim Chilewski
date: 2026-12-05
tags:
    - attack.credential-access
    - attack.t1003.001
    - attack.t1003.006
logsource:
    category: process_creation
    product: windows
detection:
    selection_metadata:
        - OriginalFileName: 'mimikatz.exe'
        - Image|endswith: '\mimikatz.exe'
    selection_cli:
      CommandLine|contains:
        - 'sekurlsa::'
        - 'lsadump::'
        - 'kerberos::'
        - 'privilege::debug'
        - 'token::elevate'
        - 'dpapi::'
        - 'crypto::'
    condition: 1 of selection_*
falsepositives:
    - Autoryzowany pen test i ćwiczenia red teamowców
    - Narzędzia DFIR i skanery bezpieczeństwa
level: high
```

**Logika:** alert, gdy **oryginalna nazwa pliku to `mimikatz.exe`** LUB nazwa obrazu kończy się na `\mimikatz.exe` LUB wiersz poleceń zawiera któryś z modułów Mimikatza (`sekurlsa::`, `lsadump::`, `kerberos::`, `privilege::debug`, `token::elevate`, `dpapi::`, `crypto::`).

## Generowanie ID reguły (PowerShell)

Pole `id` musi być unikalnym UUID. Wygenerowałem je w PowerShellu:

```powershell
[guid]::NewGuid()
```

```
Guid
----
c5edb33a-93ad-4fb0-8957-215267887804
```

<img width="727" height="215" alt="Zrzut ekranu (1658)" src="https://github.com/user-attachments/assets/f1d9871d-1ea5-49e0-a845-5bbba6dfa3bb" />


## Środowisko i instalacja (Windows)

Pracowałem na Windowsie, w terminalu VS Code (PowerShell). Wymagane było:

1. **Python** (zainstalowany przez winget):
   ```powershell
   winget install Python.Python.3.12
   ```
<img width="868" height="278" alt="Zrzut ekranu (1664)" src="https://github.com/user-attachments/assets/511981e2-a5d2-4c5d-8177-3ffa1fa252e5" />


2. **sigma-cli**:
   ```powershell
   pip install sigma-cli
   ```
<img width="654" height="314" alt="Zrzut ekranu (1663)" src="https://github.com/user-attachments/assets/239f84ab-4ebc-4dcb-81f0-bc633d46d9f6" />


<img width="1678" height="231" alt="Zrzut ekranu (1662)" src="https://github.com/user-attachments/assets/3b2c4ee9-a12b-4d94-a678-f50efe208edd" />


3. **Wtyczki (backendy)** do konwersji na zapytania SIEM:
   ```powershell
   sigma plugin install splunk
   sigma plugin install elasticsearch
   sigma plugin install kusto
   ```
<img width="554" height="255" alt="Zrzut ekranu (1666)" src="https://github.com/user-attachments/assets/4793fe23-80da-4239-aaa9-fb40b4335b50" />


   Wtyczkę `kusto` (KQL) później **odinstalowałem**, bo psuła działanie całego `sigma` (szczegóły w sekcji "Problemy").

## Walidacja (`sigma check`)

```powershell
sigma check .\mimikatz_proc_creation.yml
```

Pierwszy wynik (przed poprawką) pokazał jedno ostrzeżenie:

```
issue=InvalidATTACKTagIssue severity=medium description=Invalid MITRE ATT&CK tagging tag=attack.credential_access
Found 0 errors, 0 condition errors and 1 issues.
```

<img width="1469" height="383" alt="Zrzut ekranu (1665)" src="https://github.com/user-attachments/assets/3cca79fd-2780-4681-b5b8-ea5784b81b45" />


Po poprawce tagu (`attack.credential-access`, z myślnikiem) walidacja przechodzi bez uwag:

```
Found 0 errors, 0 condition errors and 0 issues.
No rule errors found.
No condition errors found.
No validation issues found.
```

<img width="663" height="252" alt="Zrzut ekranu (1668 1)" src="https://github.com/user-attachments/assets/747cfda2-e57d-4a4a-b9ca-6ea5374abf10" />



## Konwersja na zapytania SIEM-owe

### a) Splunk (CIM, pipeline: `splunk_cim`)

```powershell
sigma convert -t splunk -p splunk_cim mimikatz_proc_creation.yml
```

```
Processes.original_file_name="mimikatz.exe" OR Processes.process_path="*\\mimikatz.exe" OR Processes.process IN ("*sekurlsa::*", "*lsadump::*", "*kerberos::*", "*privilege::debug*", "*token::elevate*", "*dpapi::*", "*crypto::*")
```

### b) Elastic (EQL, pipeline: `ecs_windows`)

```powershell
sigma convert -t eql -p ecs_windows mimikatz_proc_creation.yml
```

```
any where (process.pe.original_file_name:"mimikatz.exe" or process.executable:"*\\mimikatz.exe") or (process.command_line like~ ("*sekurlsa::*", "*lsadump::*", "*kerberos::*", "*privilege::debug*", "*token::elevate*", "*dpapi::*", "*crypto::*"))
```

<img width="1680" height="179" alt="Zrzut ekranu (1668)" src="https://github.com/user-attachments/assets/82a9d1fb-265f-455e-a2ba-29598b6a70bb" />



## Problemy napotkane podczas pisania (do zapamiętania na przyszłość)

### Problem 1 - błąd składni YAML (wcięcia)

```
Error: Error while converting: YAML syntax error: while parsing a block mapping
expected <block end>, but found '<block mapping start>'
  in "mimikatz_proc_creation.yml", line 23, column 6
```

`selection_metadata:` i `selection_cli:` leżały w różnych kolumnach, a to elementy tego samego poziomu pod `detection:`. W YAML elementy tego samego poziomu muszą mieć **identyczne** wcięcie, a ich zawartość wcięcie większe. Poprawka: po 4 spacje na poziom, bez tabulatorów.

### Problem 2 - wtyczka `kusto` psuje całe `sigma`

Po zainstalowaniu wtyczki `kusto` każde polecenie `sigma` kończyło się błędem importu:

```
ImportError: cannot import name 'SigmaTransformationError' from 'sigma.processing.transformations'
```

Przyczyna: niezgodność wersji wtyczki `kusto` z zainstalowanym pySigma (2.4.0). Błąd pojawiał się już przy samym starcie `sigma`, bo narzędzie ładuje wszystkie zainstalowane wtyczki. 

**Rozwiązanie:** odinstalowanie wtyczki:
```powershell
py -m pip uninstall -y pysigma-backend-kusto
```
Po tym `sigma list targets` działa i pokazuje dostępne backendy:

```
lucene, eql, esql, elastalert, splunk, splunk_spl2
```

### Problem 3 - `splunk_cim` nie obsługuje pól `Product` i `Description`

Pierwsza wersja reguły miała w `selection_metadata` cztery warunki:

```yaml
selection_metadata:
    - OriginalFileName: 'mimikatz.exe'
    - Product: 'mimikatz'
    - Description: 'mimikatz for Windows'
    - Image|endswith: '\mimikatz.exe'
```

Konwersja do Splunk CIM kończyła się błędem:

```
Error: Error while converting: The Splunk Data Model Sigma backend supports only the following fields for process_creation log source: CommandLine,Computer,CurrentDirectory,Image,IntegrityLevel,OriginalFileName,ParentCommandLine,ParentImage,ParentProcessGuid,ParentProcessId,ProcessGuid,ProcessId,User
```

CIM (Common Information Model) ma ograniczoną listę pól dla `process_creation`. Pól `Product` i `Description` (metadane z Sysmona) nie obsługuje. **Rozwiązanie:** usunąłem te dwie linie. Detekcji to nie osłabia, bo `OriginalFileName` niesie tę samą informację (`mimikatz.exe`), a wykrywa także przemianowany plik. Dzięki temu jedna reguła konwertuje się do Splunk CIM i Elastic EQL bez wyjątków.



## Ściąga: pola obsługiwane przez `splunk_cim` dla `process_creation`

`CommandLine`, `Computer`, `CurrentDirectory`, `Image`, `IntegrityLevel`, `OriginalFileName`, `ParentCommandLine`, `ParentImage`, `ParentProcessGuid`, `ParentProcessId`, `ProcessGuid`, `ProcessId`, `User`.

## Wniosek

`sigma check` sprawdza składnię i dobre praktyki (np. poprawność tagów MITRE), ale nie to, czy reguła da się skonwertować do konkretnego SIEM-a. Konwersja zależy od **pipeline'u i backendu** - każdy z nich obsługuje inny zestaw pól. Reguła pisana "pod wiele backendów" powinna używać pól wspólnych (`OriginalFileName`, `Image`, `CommandLine`), a metadane specyficzne dla Sysmona (`Product`, `Description`) lepiej zostawić do osobnej wersji pod Sysmon. Dodatkowo: jedna zepsuta wtyczka potrafi zablokować całe `sigma`, więc nowe backendy warto instalować pojedynczo i po każdym sprawdzać `sigma list targets`.

## Finalna reguła w VS Code
<img width="1128" height="971" alt="Zrzut ekranu (1670)" src="https://github.com/user-attachments/assets/9acb9b11-7ac0-4205-a2eb-b559ee19b13c" />

