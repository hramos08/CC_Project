# Avaliação de segurança (red team)

Este documento cobre a secção 4 do enunciado do Assignment #2: o plano dos
ataques (ponto **h**), os resultados e as medidas de defesa ou mitigação (ponto
**i**). Os scripts estão em [`../infra/attacks/`](../infra/attacks/) e as
evidências em `evidence/<data>/attack-*.txt` (lado do atacante) e
`evidence/<data>/fw-*.txt` (lado da firewall).

> **Resumo.** Atacaram-se **dois serviços principais, a web e o SSH**, e também
> a firewall que os expõe, a partir da Internet, como faria um atacante real.
> Foram 5 ataques: reconhecimento, MITM, adivinhação de passwords no login web,
> injeção e varrimento da aplicação, e força bruta e inundação de ligações ao
> SSH. Em cada um mede-se até onde o atacante chega e qual a camada que o trava.

---

## 1. Regras de compromisso (acordadas com a blue team)

| Regra | Valor |
|---|---|
| Origem dos ataques | O Mac, do lado WAN da Firewall VM: a mesma posição de qualquer cliente na Internet. Não há acesso prévio às redes internas |
| Alvo | O endereço WAN da Firewall VM: 443 e 80 vão para o nginx da DMZ, 22 vai para o sshd da Internal VM |
| Conhecimento do atacante | Os nomes públicos (`www.cc.local`, `ssh.cc.local`). Nos testes de MITM, a vítima confia na CC Root CA e na CA de host SSH, como os clientes da organização |
| Fora de âmbito | Negação de serviço volumétrica (que poderia derrubar o portátil do laboratório), engenharia social e acesso físico às VMs |
| Depois de cada ataque | A blue team recolhe a evidência na consola da Firewall VM (`fw-evidence.sh`) e levanta o ban, para o ataque seguinte poder correr |
| Critério | Cada passo termina com `RESULT BLOCKED` (a defesa travou) ou `RESULT SUCCEEDED` (o atacante conseguiu) |

---

## 2. Plano de ataque (ponto h)

### Ataque 0: reconhecimento (firewall, todos os serviços)

| | |
|---|---|
| **Ferramentas** | `nmap`: TCP connect scan às 65 535 portas, UDP (53, 123, 161, 500, 514, 4500), `-sV` e os scripts NSE `ssl-enum-ciphers`, `ssh2-enum-algos`, `ssh-auth-methods`, `ssh-hostkey`, `http-title`, `http-server-header`. Opcionalmente, uma rota para 10.0.0.0/8 através da firewall |
| **Lógica** | Mapear o que está exposto e com que versões e algoritmos. Cada achado indica um ataque possível: TLS antigo leva a downgrade, password no SSH leva a força bruta, uma BD exposta leva a acesso direto |
| **Justificação** | É sempre o primeiro passo de um atacante real e não tem custo. Também verifica a política de *default deny* da firewall do ponto de vista de quem está de fora |

### Ataque 1: man-in-the-middle no HTTPS e no SSH

| | |
|---|---|
| **Ferramentas** | `openssl` (CA falsa com o mesmo nome da CC Root CA, certificado autoassinado, `s_server`), `sshd` sem privilégios com uma chave de host própria e com um certificado de uma CA de host falsa, `curl`, `ssh` |
| **Lógica** | O atacante põe-se no caminho da vítima (ARP spoofing numa rede Wi-Fi, um ponto de acesso falso, uma resposta DNS envenenada para `www.cc.local`). Depois faz-se passar pelo servidor para ler passwords, códigos TOTP e cookies, ou comandos SSH. O redirecionamento é simulado (`curl --connect-to`, `ssh` para uma porta local). O que decide o ataque é se o cliente da vítima aceita o servidor falso, e isso é testado de verdade. Verifica-se também se o site real permite *SSL stripping*: conteúdo em HTTP ou falta de HSTS |
| **Justificação: faz sentido?** | **Sim.** Os utilizadores do site e o administrador SSH ligam-se a partir da Internet, a partir de redes que a organização não controla, e esse é o cenário clássico de MITM. Não faria sentido um MITM *dentro* das zonas internas: exigiria já ter comprometido uma VM, e esses fluxos (app→BD, logs) também usam TLS 1.3 com verificação do nome, já testada no `internal-test.txt` |

### Ataque 2: adivinhação de passwords no login web (2FA)

| | |
|---|---|
| **Ferramentas** | (2a) um atacante em `curl` que se comporta como um browser: obtém o formulário, guarda o cookie e envia o token CSRF. (2b) `hydra https-post-form`, a ferramenta de referência |
| **Lógica** | Ataque de dicionário ou *credential stuffing* contra utilizadores prováveis (`alice`, `admin`, `editor`), o mais rápido possível. Com `KNOWN=utilizador:password` insere-se a password **certa** de uma conta de teste a meio da lista, para simular uma password roubada |
| **Justificação** | O login é a única porta do serviço web e o ataque mais comum contra qualquer site. Testa as políticas *2FA*, *limite de pedidos* e *ban após mais de 2 falhas* (Fail2ban) |
| **O que se mede** | Quantas tentativas o atacante consegue fazer e que camada o trava: 401 da app, 429 do nginx (`limit_req`) ou ban do Fail2ban na firewall. Mede-se também se a resposta revela que a password estava certa |

### Ataque 3: varrimento e injeção na aplicação web

| | |
|---|---|
| **Ferramentas** | `gobuster` (descoberta de conteúdo), `curl` com *payloads* e um User-Agent de browser, e `sqlmap` (opcional) no formulário de login |
| **Lógica** | (3a) Procurar ficheiros esquecidos e páginas de administração: `.git`, `.env`, cópias de segurança, `/admin`, `/server-status`, `/health`. (3b) Procurar falhas de injeção: SQL injection (a app está ligada à ORG-DB), XSS, path traversal/LFI, injeção de comandos, Log4Shell e Shellshock. (3c) Automatizar a SQLi com o `sqlmap` |
| **Justificação** | Por trás da web está a base de dados: uma SQLi daria acesso à tabela `users`, com os hashes e os segredos TOTP cifrados, mesmo sem login. É o segundo vetor mais comum contra aplicações web (OWASP Top 10: A03 Injection, A05 Misconfiguration) |

### Ataque 4: SSH (acesso de administração, bastion)

| | |
|---|---|
| **Ferramentas** | `bash /dev/tcp` (inundação de ligações), `hydra ssh` e `ssh` com chaves aleatórias e com um certificado de utilizador forjado (CA do atacante, *principal* `admin`) |
| **Lógica** | (4a) Abrir 20 ligações sem autenticar ao mesmo tempo, para encher os *slots* de pré-autenticação (`MaxStartups`) e impedir a entrada dos administradores. (4b) Força bruta de passwords. (4c) *Spraying* de chaves contra 14 utilizadores comuns, mais o certificado forjado |
| **Justificação** | O SSH é a porta para a rede interna (bastion) e, por isso, o alvo mais valioso. Força bruta ao SSH é o ataque mais frequente na Internet. Testa as políticas *autenticação por certificados*, *máximo de 5 sessões* e *ban de quem falha* |

### Porque não outros ataques

- **Ataque direto à ORG-DB ou à CA:** o reconhecimento mostra que não estão
  expostas. Só seriam atacáveis depois de comprometer uma VM, e por isso ficaram
  como cenário de movimento lateral, já coberto pelos testes de segmentação.
- **Downgrade de TLS:** é coberto pelo reconhecimento (`ssl-enum-ciphers`). Se
  só existe TLS 1.3, não há versão antiga para onde forçar a ligação.
- **DoS volumétrico (SYN flood):** ficou fora de âmbito. Seria um teste ao
  portátil do laboratório, não à configuração. A mitigação descreve-se no
  ponto 4.

---

## 3. Resultados (ponto i)

> **Executado no laboratório a 2026-12-12/13.** A coluna "Esperado" é o que a
> configuração implica; a coluna "Obtido" vem das linhas `RESULT` de
> `evidence/2026-12-12/attack-*.txt`, confirmadas com `fw-*.txt`. Todos os passos
> defensivos deram `BLOCKED`; os únicos `SUCCEEDED` são os casos de contraste
> (vítima que ignora o erro de certificado, cliente SSH sem a CA de host), que
> servem para justificar as medidas. **Nenhum ataque conseguiu aceder a um
> serviço.**

### Ataque 0: reconhecimento

| Passo | Esperado | Obtido |
|---|---|---|
| TCP, 65 535 portas | Abertas só 22, 80 e 443. As outras estão *filtered*: são descartadas sem RST, o que também atrasa o scan | **Confirmado.** `Not shown: 65533 filtered tcp ports (no-response)`, 80 e 443 abertas; o 22 aberto confirmado pelo scan dirigido (a sua sonda perdeu-se na enxurrada das 65 535). O scan por ligação demorou ~20 min e o SYN não atravessa o NAT do Fusion: o *default deny* torna o reconhecimento lento e pouco fiável |
| UDP | Nenhuma porta aberta (DNS, NTP, SNMP e IKE não estão expostos) | **Confirmado.** 53, 123, 161, 500, 514 e 4500 todas `open\|filtered` (descartadas). `BLOCKED: no UDP service exposed` |
| TLS (443) | Só TLSv1.3, AES-256-GCM e ChaCha20. Sem TLS 1.0, 1.1 ou 1.2 | **Confirmado.** `BLOCKED: only TLSv1.3 offered`. (A nota de cifra "A" não foi extraída pelo script, mas o `ssl-enum-ciphers` não ofereceu nenhuma versão abaixo de 1.3) |
| SSH (22) | Autenticação só `publickey`. Troca de chaves `mlkem768x25519-sha256` primeiro. Sem SHA-1, CBC ou RSA | **Confirmado.** `publickey` única; `kex: mlkem768x25519-sha256, sntrup761x25519-sha512, curve25519-sha256`; host `ssh-ed25519`; cifras `chacha20-poly1305`, `aes256-gcm`; MAC `hmac-sha2-512-etm` |
| Versões | O nginx não divulga a versão (`server_tokens off`). O OpenSSH divulga a sua no *banner*, o que é inevitável no protocolo | **Confirmado.** `nginx` sem versão; `OpenSSH 10.0p2 Debian 7+deb13u4`. `BLOCKED: nginx version not disclosed` |
| Rota para 10.0.0.0/8 | Todos os endereços e portas internos estão *filtered* (anti-spoofing e `forward` com *policy drop*) | Não testado nesta execução (não se adicionou a rota). A segmentação está coberta pelo `internal-test.txt` e `dmz-test.txt` |
| Deteção | O scan **não** é banido: o Fail2ban não tem regra para scans. Só fica no log da firewall (`CC-FW DROP`, com limite de linhas por minuto) | **Confirmado.** O reconhecimento não foi banido; a firewall registou os `CC-FW DROP` (ver `fw-00-recon` não recolhido, mas visível no `fw-30-web-scan.txt`) |

### Ataque 1: MITM

| Passo | Esperado | Obtido |
|---|---|---|
| Vítima com a CC Root CA e uma CA falsa com o mesmo nome | **Bloqueado**: a assinatura não verifica (o nome é igual, a chave não) | **Bloqueado** (`curl exit 35`). As impressões digitais provam-no: falsa `4D:1A:F8…`, real `8C:AF:14:E5…` |
| Vítima com a CC Root CA e um certificado autoassinado | **Bloqueado**: `self-signed certificate` | **Bloqueado** (`curl exit 60: self signed certificate`) |
| Vítima só com as CAs públicas | **Bloqueado**: `unable to get local issuer certificate` | **Bloqueado** (`curl exit 60: unable to get local issuer certificate`) |
| Vítima que ignora erros (`curl -k`, "Avançar mesmo assim") | **Conseguido**: o atacante lê o pedido em claro | **Conseguido** (caso de contraste: com a verificação desligada, o servidor falso é aceite) |
| HTTP → HTTPS | **Bloqueado**: só um 301, sem formulário nem cookie em HTTP | Não medido: o Mac estava banido de um ataque anterior (`http → 000`), os testes de *SSL stripping* foram saltados. A config do nginx (80 → 301) e o HSTS estão no `web-test.txt` |
| HSTS | **Bloqueado** a partir da 2.ª visita (`max-age=31536000; includeSubDomains`). Sem `preload`, a 1.ª visita de um browser novo ainda pode sofrer *SSL stripping* | Idem (saltado por ban) |
| SSH: vítima com `@cert-authority` e chave de host falsa | **Bloqueado**: `Host key verification failed` | **Bloqueado**: `No ED25519 host key … Host key verification failed` |
| SSH: certificado de host de uma CA falsa | **Bloqueado** | **Bloqueado**: `Host key verification failed for ssh.cc.local` |
| SSH: cliente TOFU (sem a CA de host) | **Conseguido**: a 1.ª ligação aceita o servidor falso. Mesmo assim, a autenticação por chave não pode ser reencaminhada | **Conseguido** (caso de contraste): o host falso é aceite, mas segue-se `Permission denied (publickey)` — a autenticação não é reencaminhável |

### Ataque 2: login web

| Passo | Esperado | Obtido |
|---|---|---|
| Tentativas com resposta da app | 401 com a mensagem única "Invalid username, password or code." | **Confirmado.** 8 tentativas com `401 Invalid username, password or code.` |
| Password certa sem o TOTP | 401, **mesma mensagem e mesmo tamanho** de resposta: não há oráculo | **Confirmado.** A password certa (tentativa #7) deu o mesmo `401` e o mesmo tamanho: `wrong=904 right=904`. `BLOCKED: no oracle` |
| nginx `limit_req` | 429 se o atacante for mais rápido do que o Fail2ban | Não observado (`429: 0`): o Fail2ban baniu antes de o `limit_req` disparar |
| Fail2ban `cc-app-login` (3 falhas em 10 min) | Ban de **todas as portas** durante 30 min, a dobrar em cada reincidência | **Confirmado.** Ban à tentativa #9 (9 s); daí em diante `000 no answer`. O `fw-20-web.txt` mostra `[cc-app-login] Ban 172.16.164.1` e `banned total: 2`. O ban não é instantâneo (os logs viajam por RELP/TLS), mas corta em segundos |
| hydra | 403 em todas as tentativas, porque não envia o token CSRF (`reason=csrf`). É banido ao fim de 3 tentativas | **Confirmado.** Todas as tentativas foram `reason=csrf`, banido à 3.ª, `hydra exit 124` (só *timeouts* depois). O `app.log` na firewall mostra `LOGIN FAIL … reason=csrf` |
| Cálculo | Com um ban de 30 min ao fim de 3 tentativas, a dobrar: menos de 15 tentativas por dia e por IP. Mesmo com a password certa, acertar no TOTP (10⁶ códigos, uso único) tem uma probabilidade de cerca de 10⁻⁵ por dia | (análise) |

### Ataque 3: varrimento e injeção

| Passo | Esperado | Obtido |
|---|---|---|
| gobuster (User-Agent do scanner) | 403 do ModSecurity e ban pelo `cc-nginx-modsecurity` (5 bloqueios) | **Confirmado.** O `gobuster` recebeu 403 em tudo e desistiu (deteção de *wildcard* a 403). O `fw-20-web.txt` mostra `cc-nginx-modsecurity … banned total: 1` |
| Os mesmos caminhos com um browser | Só `/login` devolve 200. `.git`, `.env` dão 403 ou 404 | **Confirmado.** `/login` 200; `/.git/HEAD` 403; `/.env` 403; `/config.json` 403; `/admin` 404; `/backup.zip` 404. `BLOCKED: nothing exposed besides the login page` |
| SQLi, XSS, LFI, comandos, Log4Shell, Shellshock | 403 do WAF | **Confirmado.** 10 de 12 *payloads* com `403`; path traversal `400`; pedido normal `200`. `BLOCKED: ModSecurity blocked the payloads`. O `nginx.log` na firewall: `ModSecurity: Access denied with code 403` |
| SQLi que passasse o WAF | Sem efeito: todas as queries da app são parametrizadas (`$1`) | (análise; nenhum *payload* passou o WAF) |
| sqlmap | Deteta o WAF/IPS e é banido. Nenhum parâmetro injetável | **Confirmado.** `can't establish SSL connection` (já bloqueado/banido). `BLOCKED` |

### Ataque 4: SSH

| Passo | Esperado | Obtido |
|---|---|---|
| 20 ligações ao mesmo tempo | No máximo 3 recebem o *banner* (`PerSourceMaxStartups 3`). A firewall limita a 10 ligações novas por minuto (burst 5, `ssh_meter`) | **Confirmado.** `connections that received the SSH banner: 3 of 20`. `BLOCKED: flood absorbed` |
| hydra (passwords) | `does not support password authentication`: não há nada para adivinhar | **Confirmado.** `target … does not support password authentication (method reply 4)`; `Permission denied (publickey)`. `BLOCKED` |
| Certificado forjado para `admin` | `Permission denied (publickey)`: a CA não está em `TrustedUserCAKeys` | **Confirmado.** `admin … Permission denied (publickey)` com o certificado forjado por CA falsa |
| *Spraying* de chaves | `Permission denied`, e à 3.ª falha ban do Fail2ban `cc-sshd`: *timeout* em todas as portas | **Confirmado.** Chaves aleatórias recusadas e, à 3.ª falha, `Operation timed out` em tudo. O `fw-40-ssh.txt` mostra `cc-sshd … banned total: 3`. `BLOCKED` |

---

## 4. Medidas de defesa e mitigação (ponto i)

### Já implementadas (e que os ataques exercitam)

| Ataque | Camadas que o travam |
|---|---|
| Reconhecimento | *Default deny* com DROP, sem RST. Só 3 portas expostas. Sem versões no nginx. Só TLS 1.3 e SSH só com algoritmos modernos |
| MITM | PKI própria com a CA distribuída aos clientes. Verificação do nome (SAN). HSTS de 1 ano. HTTP só redireciona. SSH com certificados de host (`@cert-authority`, sem TOFU). Autenticação por chave, que não pode ser reencaminhada |
| Login web | 2FA (Argon2id + TOTP de uso único). Mensagem única. CSRF. `limit_req` no nginx. Fail2ban em todas as portas, com ban crescente |
| Injeção | ModSecurity + OWASP CRS. Queries parametrizadas. Utilizador de BD só de leitura para as leituras. BD só alcançável a partir da DMZ e só por TLS |
| SSH | Só certificados de uma CA própria, com validade de 30 dias e KRL. `PerSourceMaxStartups`, `PerSourcePenalties`, `ssh_meter` no nftables, Fail2ban, máximo de 5 sessões e `PermitOpen` |

### Propostas (não implementadas)

| Risco residual observado | Mitigação proposta |
|---|---|
| O scan de portas não é detetado nem banido | Regra no nftables (um *meter* de portas distintas por origem) ou `psad`, a alimentar o Fail2ban |
| 1.ª visita sem HSTS (*SSL stripping*) | Diretiva `preload` e inscrição na *HSTS preload list*, para um domínio público |
| Utilizador que ignora o erro de certificado, ou phishing que pede o TOTP em tempo real (proxy reverso tipo *evilginx*) | Substituir o TOTP por **WebAuthn/FIDO2**, que está ligado à origem e não pode ser usado num site falso. Formação dos utilizadores |
| Força bruta distribuída (botnet: 2 tentativas por IP) evita os limites por IP | Limite **por conta** (atraso exponencial e bloqueio temporário), CAPTCHA a partir de N falhas, deteção de *credential stuffing* (listas de passwords vazadas no registo) |
| **O ban do Fail2ban é um vetor de DoS**: num NAT ou CGNAT partilhado, um atacante faz banir os utilizadores legítimos (no laboratório o administrador usa o mesmo Mac que o atacante, por isso fica também banido) | `ignoreip` para as redes dos administradores e acesso de administração por VPN (WireGuard) em vez de SSH exposto. Ban por conta e não só por IP |
| SSH exposto na Internet | Pô-lo atrás de uma VPN ou de *single packet authorization*. 2FA no SSH (certificado + TOTP com `pam_google_authenticator`) |
| Clientes SSH sem a CA de host (TOFU) | Distribuir o `known_hosts` com `@cert-authority` por gestão central (MDM/Ansible), ou registos SSHFP com DNSSEC |
| DoS volumétrico | SYN cookies (ativos por omissão no Linux), filtragem no fornecedor ou num CDN, `limit_conn` no nginx |
| Payload novo que passe o CRS | Subir o *paranoia level* do CRS. Manter as regras atualizadas. Correção no código (queries parametrizadas já existem) |
