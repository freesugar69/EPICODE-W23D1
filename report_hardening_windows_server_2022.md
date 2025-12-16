# Report sull'Hardening dei Sistemi: Focus su Windows Server 2022
 
**Scopo:** Descrizione del concetto di hardening dei sistemi e produzione di una checklist dettagliata per Windows Server 2022. Il report integra framework come NIST Cybersecurity Framework (CSF), CIS Benchmarks e MITRE ATT&CK, con enfasi su misure preventive contro minacce come ransomware. Compliant con normative UE (es. NIS2).

## Introduzione all'Hardening dei Sistemi

L'hardening dei sistemi è un processo sistematico di configurazione e rafforzamento di un sistema operativo, rete o applicazione per ridurre la superficie di attacco e minimizzare le vulnerabilità. Consiste nell'eliminare o disabilitare servizi, porte, account e configurazioni non essenziali, applicare patch di sicurezza tempestive, implementare controlli di accesso rigorosi (es. least privilege) e abilitare logging/monitoraggio per rilevare anomalie. 

### Caratteristiche Principali
- **Principi Guida:** Basato su "defense in depth" (strati multipli di protezione) e "least privilege" (accesso minimo necessario). Riduce il rischio di exploit iniziali (MITRE TA0001 Initial Access) e lateral movement (TA0008).
- **Benefici:** Diminuisce il tempo di rilevamento incidenti (<1 ora, NIST DE.CM-1), previene brecce (74% da fattore umano, DBIR Verizon 2023) e garantisce compliance (es. GDPR per dati, NIS2 per critical infrastructure).
- **Contesto per Windows Server 2022:** In ambienti enterprise ibridi (on-prem/cloud), l'hardening si concentra su ruoli come Active Directory (AD), file server e IIS, proteggendo da attacchi come phishing (36% brecce) o ransomware (es. Ryuk via RDP).
- **Risorse di Riferimento:** CIS Benchmarks (cisecurity.org), Microsoft Security Baselines (learn.microsoft.com/windows/security), NIST SP 800-123 (Guida Hardening Server).

L'hardening non è one-time: Richiede audit periodici (es. pen test annuali) e automazione (es. PowerShell DSC).

## Checklist di Hardening per Windows Server 2022

La checklist è strutturata per categoria, con Level 1 (base, low effort) e Level 2 (avanzato). Ogni voce include descrizione, passi di implementazione, razionale di sicurezza e metriche di verifica. Implementa in VM isolata prima di produzione; usa tool gratuiti come MBSA o PowerShell per audit.

### 1. Gestione Account e Accesso (Priorità Alta)
- **Abilita Account Lockout Policy (Level 1):**  
  *Descrizione e Caratteristiche:* Configura blocchi automatici dopo 5-10 tentativi di login falliti (durata 15-30 minuti, reset dopo 30 min). Previene attacchi brute-force o credential stuffing.  
  *Passi:* Apri `gpedit.msc` > Computer Configuration > Windows Settings > Security Settings > Account Policies > Account Lockout Policy. Imposta "Account lockout threshold" a 5, "duration" a 15 min.  
  *Razionale:* Riduce rischio persistence (MITRE TA0003); statistiche DBIR: 44% brecce da social engineering/phishing.  
  *Metriche:* Testa con login falliti; verifica Event ID 4740 in Event Viewer.

- **Implementa Least Privilege e MFA (Level 2):**  
  *Descrizione e Caratteristiche:* Rimuovi account admin inutili; usa Just-In-Time (JIT) access e Multi-Factor Authentication (MFA) per RDP/AD. Integra con Azure AD per ibrido.  
  *Passi:* Audit con `net user`; disabilita guest/built-in admin (`lusrmgr.msc`); abilita MFA via Azure AD Connect.  
  *Razionale:* Zero Trust model (NIST SP 800-207); previene escalation (TA0004 Privilege Escalation).  
  *Metriche:* Copertura MFA >90%; audit mensile con `Get-LocalUser`.

- **Disabilita e Rinomina Account Default (Level 1):**  
  *Descrizione e Caratteristiche:* Disabilita Guest e rinomina Administrator (es. in "AdminTech").  
  *Passi:* `lusrmgr.msc` > Users > Right-click > Disable/Rename.  
  *Razionale:* Blocca accessi default (es. Mimikatz attacks).  
  *Metriche:* Verifica con `whoami /all`; no SID 500 in uso.

### 2. Patching e Aggiornamenti (Priorità Alta)
- **Abilita Automatic Updates e WSUS (Level 1):**  
  *Descrizione e Caratteristiche:* Configura patch automatiche mensili; usa Windows Server Update Services (WSUS) per deployment centralizzato.  
  *Passi:* Settings > Update & Security > Windows Update > Advanced > Automatic. Per WSUS: Installa role via Server Manager.  
  *Razionale:* Copre CVE (es. 60% exploit su unpatched software, NIST); riduce zero-day.  
  *Metriche:* Verifica con `Get-HotFix`; 100% patch applicate entro 7 giorni.

- **Audit e Test Patch (Level 2):**  
  *Descrizione e Caratteristiche:* Testa patch in staging; usa SCAP per compliance.  
  *Passi:* `wusa /quiet /norestart` per install; testa rollback in VM.  
  *Razionale:* Evita downtime; integra con CIS Controls.  
  *Metriche:* Nessun high-risk CVE (scan con Nessus Essentials).

### 3. Configurazione Firewall e Rete (Priorità Media)
- **Abilita Windows Defender Firewall (Level 1):**  
  *Descrizione e Caratteristiche:* Blocca inbound default; permetti solo porte essenziali (es. 3389 RDP da IP specifici, 445 SMB). Profili: Domain/Private/Public.  
  *Passi:* `wf.msc` > Inbound Rules > Enable > Customize per app.  
  *Razionale:* Segmenta traffico (NIST PR.AC-5); previene lateral movement.  
  *Metriche:* `netstat -an` mostra <10 porte aperte; test con Nmap.

- **Disabilita Servizi/Porte Non Necessari (Level 1):**  
  *Descrizione e Caratteristiche:* Stoppa RDP/SMBv1 se inutili; disabilita NetBIOS.  
  *Passi:* `services.msc` > RDP > Disabled; regedit per SMB1 (HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters > SMB1Protocol=0).  
  *Razionale:* Riduce superficie (WannaCry via SMBv1).  
  *Metriche:* Scan porte con `Test-NetConnection`.

### 4. Crittografia e Protezione Dati (Priorità Media)
- **Abilita BitLocker (Level 2):**  
  *Descrizione e Caratteristiche:* Crittografa dischi con TPM; key recovery offsite/immutabile.  
  *Passi:* `manage-bde -on C: -RecoveryPassword` o GUI in Control Panel.  
  *Razionale:* Protegge at-rest data (TA0009 Collection); NIS2 compliant.  
  *Metriche:* Verifica con `manage-bde -status`; 100% drive crittografati.

- **Implementa AppLocker/WDAC (Level 2):**  
  *Descrizione e Caratteristiche:* Whitelist exe/script; blocca unsigned code.  
  *Passi:* `gpedit.msc` > Administrative Templates > AppLocker > Enforce rules.  
  *Razionale:* Controlla execution (TA0002); anti-malware.  
  *Metriche:* Test run exe non autorizzato (bloccato).

### 5. Logging e Monitoraggio (Priorità Alta)
- **Configura Advanced Auditing (Level 1):**  
  *Descrizione e Caratteristiche:* Audit logon, file access; mantieni log 90 giorni.  
  *Passi:* `gpedit.msc` > Audit Policy > Enable Success/Failure.  
  *Razionale:* Rileva incidenti (NIST DE.CM-1).  
  *Metriche:* Event Viewer > Security > >1000 eventi/giorno.

- **Installa Sysmon (Level 2):**  
  *Descrizione e Caratteristiche:* Log dettagliati processi/network/file.  
  *Passi:* Scarica Sysinternals; `sysmon.exe -i config.xml` (usa Microsoft baseline config).  
  *Razionale:* Migliora EDR; utile per Procmon.  
  *Metriche:* Verifica log in Event Viewer (Channel: Microsoft-Windows-Sysmon/Operational).

### 6. Protezione Endpoint (Priorità Alta)
- **Configura Windows Defender (Level 1):**  
  *Descrizione e Caratteristiche:* Real-time scan, cloud protection; tamper protection.  
  *Passi:* Windows Security > Virus & threat protection > Manage settings.  
  *Razionale:* Blocca ransomware; <5% falsi positivi.  
  *Metriche:* Scan completo settimanale; report Defender.

- **Abilita Secure Boot e Credential Guard (Level 2):**  
  *Descrizione e Caratteristiche:* Protegge kernel; VBS per isolation.  
  *Passi:* BIOS VM > Enable Secure Boot; `msinfo32` per verifica.  
  *Razionale:* Anti-rootkit (TA0005).  
  *Metriche:* `Get-ComputerInfo` mostra abilitato.

### 7. Gestione Servizi e Applicazioni (Priorità Bassa)
- **Audit/Disabilita Servizi Inutili (Level 1):**  
  *Descrizione e Caratteristiche:* Stoppa Print Spooler, Telephony.  
  *Passi:* `services.msc` > Set Manual/Disabled.  
  *Razionale:* Riduce CVE (PrintNightmare).  
  *Metriche:* `sc query` mostra solo essenziali.

## Implementazione, Timeline e Verifica
- **Piano Fasi:**  
  - Fase 1 (Account/Firewall): 1-2 giorni.  
  - Fase 2 (Patching/Logging): 1 settimana.  
  - Fase 3 (Crittografia/Endpoint): 3-5 giorni.  
  - Audit: Mensile con PowerShell (`Invoke-SecurityPolicyCheck`); pen test annuale.
- **Risorse Necessarie:** Accesso admin; tool gratuiti (CIS, Sysinternals). Costi: 0€ base; 500-1000€/anno per SIEM (Splunk free tier).
- **Metriche Successo:** Nessun high-risk finding (Nessus score >90%); tempo recovery <24h; copertura hardening >95%.
- **Rischi e Mitigazioni:** Downtime patching → Test in VM; over-hardening → Balance con performance.

## Template Checklist (Per Uso Pratico)
| Categoria | Voce | Stato | Note/Verifica |
|-----------|------|-------|---------------|
| Account | Lockout Policy | [ ] | Event ID 4740 |
| Patching | WSUS Config | [ ] | Get-HotFix |
| Firewall | Regole Inbound | [ ] | netstat -an |
| Crittografia | BitLocker | [ ] | manage-bde -status |
| Logging | Sysmon | [ ] | Event Viewer |
| Endpoint | Defender | [ ] | Scan Report |
| Servizi | Print Spooler Off | [ ] | services.msc |

## Risorse Aggiuntive
- CIS Benchmarks Windows Server 2022: https://www.cisecurity.org/benchmark/microsoft_windows_server
- Microsoft Security Baseline: https://learn.microsoft.com/en-us/windows/security/operating-system-security/device-management/windows-security-configuration-framework
- NIST SP 800-123: https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-123.pdf
- DBIR Verizon 2023: https://www.verizon.com/business/resources/reports/dbir/
- Per NIS2: https://digital-strategy.ec.europa.eu/en/policies/nis2-directive

Questo report è scalabile per media impresa (es. 200 dipendenti, ibrido). Per personalizzazioni o test su VM, fornisci dettagli.

**Fine Report**
