# CC Project: o que foi feito e porquê

Este documento resume e explica todo o trabalho do Assignment #2: o que foi
implementado, para que serve cada peça e que testes o comprovam. Cada secção
abre com um **Resumo** curto; o resto da secção é o detalhe.

Os comandos e a instalação passo a passo estão em
[`../infra/INSTALL.md`](../infra/INSTALL.md). A referência técnica de cada
máquina está no `README.md` da sua pasta em [`../infra/`](../infra/).

---

## Índice

1. [Resumo geral](#1-resumo-geral)
2. [Ponto de partida: Assignment #1 e as alterações do professor](#2-ponto-de-partida)
3. [Arquitetura](#3-arquitetura)
4. [Princípios aplicados em toda a infraestrutura](#4-princípios-aplicados-em-toda-a-infraestrutura)
5. [Integridade da configuração (HMAC-SHA3-256)](#5-integridade-da-configuração-hmac-sha3-256)
6. [Firewall VM](#6-firewall-vm)
7. [CA VM: a PKI (EJBCA) e a CA de SSH](#7-ca-vm-a-pki-ejbca-e-a-ca-de-ssh)
8. [Internal VM: ORG-DB e SSH](#8-internal-vm-org-db-e-ssh)
9. [DMZ VM: nginx, WAF e aplicação web](#9-dmz-vm-nginx-waf-e-aplicação-web)
10. [Canal de logs e Fail2ban](#10-canal-de-logs-e-fail2ban)
11. [Certificados emitidos](#11-certificados-emitidos)
12. [Testes e evidências](#12-testes-e-evidências)
13. [Desempenho e custo das medidas de segurança](#13-desempenho-e-custo-das-medidas-de-segurança)
14. [Instalação no laboratório: problemas encontrados e soluções](#14-instalação-no-laboratório-problemas-encontrados-e-soluções)
15. [Compromissos e limitações conhecidas](#15-compromissos-e-limitações-conhecidas)
16. [Mapa do repositório](#16-mapa-do-repositório)

---

## 1. Resumo geral

> **Resumo.** Uma organização fictícia ("CC Lab") com quatro máquinas virtuais
> Debian 13: uma firewall central e uma VM por zona de rede (CA, DMZ, Internal).
> O site público tem HTTPS só com TLS 1.3, um WAF e login com password + código
> TOTP. A base de dados só aceita ligações cifradas da aplicação. Todos os
> certificados vêm de uma PKI própria (EJBCA), e o SSH de administração só
> aceita certificados OpenSSH. A configuração de todos os serviços está
> protegida contra alterações por HMAC-SHA3-256. Os logs de segurança vão
> cifrados para a firewall, onde o Fail2ban bane os atacantes.
> **273 testes automáticos passam, 0 falham** (11/12/2026).

| Área | O que existe |
|---|---|
| Rede | 3 zonas isoladas + WAN. A firewall bloqueia tudo por defeito e só deixa passar 8 fluxos. Cada VM tem também a sua própria firewall |
| PKI | EJBCA CE 9.6.3: **CC Root CA**, mantida offline, e **CC Issuing CA**. Chaves ECDSA P-384, assinaturas SHA-384, OCSP e CRL |
| Web | nginx com TLS 1.3 (troca de chaves pós-quântica X25519MLKEM768), ModSecurity + OWASP CRS, limites de pedidos, cabeçalhos de segurança |
| Aplicação | Node.js/Express. Login com Argon2id + TOTP, papéis *editor*/*reader*, proteção CSRF, base de dados sempre por TLS 1.3 |
| Base de dados | PostgreSQL 17. Só TLS 1.3, só a partir da DMZ, SCRAM-SHA-256, utilizador de escrita separado do de leitura |
| SSH | OpenSSH nativo. Só certificados, troca de chaves pós-quântica, máximo de 5 sessões, túneis só para destinos autorizados |
| Integridade | HMAC-SHA3-256 sobre a configuração de todos os serviços, verificado antes de cada arranque e a cada 60 s |
| Logs | rsyslog com RELP sobre TLS 1.3 e autenticação mútua. Fail2ban na firewall, com 4 regras (jails) |

---

## 2. Ponto de partida

> **Resumo.** O Assignment #1 desenhou a infraestrutura. O Assignment #2
> implementa-a. Depois da revisão do professor, passou-se a usar uma VM por
> zona, o SSH deixou de estar num container, toda a PKI passou para o EJBCA e o
> SoftHSM2 foi retirado.

O Assignment #1 propunha containers num único Docker host: um container para o
SSH, uma Root CA separada feita com OpenSSL, e as chaves guardadas no SoftHSM2.
O professor pediu estas alterações:

| Antes (Assignment #1) | Agora | Porquê |
|---|---|---|
| Todas as zonas no mesmo Docker host | **Uma VM por zona**: CA, DMZ e Internal, mais a Firewall VM | Cada zona passa a ter o seu próprio kernel e a sua própria rede. O isolamento é real, e não apenas redes Docker na mesma máquina |
| SSH num container | **OpenSSH nativo** na Internal VM | Um SSH de administração não deve estar dentro de um container |
| Root CA em OpenSSL + EJBCA para a Issuing CA | **Duas CAs no EJBCA**, com a Root mantida offline | Uma única ferramenta de PKI, com auditoria e gestão do ciclo de vida |
| SoftHSM2 | **Retirado.** As chaves ficam nos *crypto tokens* do EJBCA, protegidas por PIN | Um HSM só em software não acrescentava proteção real |

Os containers continuam a ser usados onde ajudam (EJBCA, nginx e a app), mas
sempre com a rede da própria VM: cada zona tem um único endereço.

---

## 3. Arquitetura

> **Resumo.** A Firewall VM é o router e a única ligação entre as zonas. Não há
> NAT entre zonas, por isso cada serviço vê o endereço real de quem se liga e
> pode filtrar por ele. A partir da Internet só chegam o site (443/80) e o SSH
> de administração (22).

```
                    Internet (o Mac, através do NAT do VMware Fusion)
                                      │  172.16.164.143
                           ┌──────────┴──────────┐
                           │     Firewall VM     │  nftables (tudo bloqueado por defeito),
                           │                     │  servidor de logs, Fail2ban
                           └──┬───────┬───────┬──┘
                   10.10.0.1  │       │       │  10.30.0.1
                              │   10.20.0.1   │
       ┌──────────────────────┘       │       └──────────────────────┐
  CA VM 10.10.0.10            DMZ VM 10.20.0.10            Internal VM 10.30.0.10
  pki.cc.local                www.cc.local                 db.cc.local / ssh.cc.local
  EJBCA (container)           nginx + ModSecurity          ORG-DB (PostgreSQL 17)
  EJBCA-DB (só 127.0.0.1)     app Node.js (127.0.0.1)      OpenSSH (bastion)
  CA de SSH
```

Diagrama completo: [`diagram/data-flow.png`](diagram/data-flow.png), com as
versões `.drawio`, `.svg` e `.pdf` na mesma pasta.

### Fluxos permitidos

Tudo o que não está nesta tabela é bloqueado pela firewall central e pela
firewall de cada VM.

| # | De | Para | Porta | Para quê |
|---|---|---|---|---|
| 1 | Internet | nginx (DMZ) | 443 → 8443, 80 → 8080 | Site em HTTPS. A porta 80 só responde com um redirecionamento (301) para HTTPS |
| 2 | Internet | sshd (Internal) | 22 | Administração, só com certificado SSH |
| 3 | nginx | app | 127.0.0.1:3000 | Dentro da DMZ VM, sem passar pela rede |
| 4 | app (DMZ) | ORG-DB (Internal) | 5432 | PostgreSQL sobre TLS 1.3 |
| 5 | nginx (DMZ) | EJBCA (CA) | 8080 | OCSP e CRL, para verificar se um certificado foi revogado |
| 6 | sshd (Internal) | EJBCA (CA) | 8443 | Túnel SSH para a consola de administração da CA |
| 7 | sshd (Internal) | CA VM | 22 | Administração da CA VM, passando pelo bastion |
| 8 | sshd (Internal) | DMZ VM | 22 | Administração da DMZ VM, passando pelo bastion |
| – | DMZ, Internal e CA | Firewall | 6514 | Logs (RELP sobre TLS 1.3) |
| – | EJBCA | EJBCA-DB | 127.0.0.1:5432 | Dentro da CA VM, nunca na rede |

A Internal VM funciona como **bastion**: é o único ponto de entrada para
administração. As outras VMs só aceitam SSH vindo dela, e a própria firewall
também.

---

## 4. Princípios aplicados em toda a infraestrutura

> **Resumo.** Defesa em profundidade, menor privilégio, chaves privadas que
> nunca saem da máquina onde são usadas, âncoras de confiança verificadas fora
> da rede, e integridade de toda a configuração.

- **Defesa em profundidade.** Cada fluxo é filtrado duas vezes: pela Firewall
  VM e pela firewall da VM de destino. Os serviços filtram uma terceira vez: o
  `pg_hba.conf` aceita só o endereço da app, o nginx limita o `/healthz` a
  127.0.0.1, e o `PermitOpen` do SSH restringe os destinos dos túneis.
- **Menor privilégio.**
  - Os containers correm sem root (`node`, `nginx`), com o sistema de ficheiros
    só de leitura, `no-new-privileges` e sem capabilities.
  - O PostgreSQL consegue ler a sua configuração e a sua chave TLS, mas não as
    consegue alterar, porque os ficheiros pertencem ao root.
  - Na base de dados há um utilizador para escrita (`app_rw`) e outro só para
    leitura (`app_ro`).
- **As chaves privadas nunca saem da máquina onde são usadas.** Cada serviço
  gera a sua chave ECDSA P-384 e envia à CA apenas o pedido de certificado
  (CSR), que contém só a chave pública.
- **Âncoras de confiança fixadas (pinning).** A impressão digital SHA-256 da CC
  Root CA, e no SSH a da user CA, é lida na consola da CA VM e escrita à mão em
  cada máquina (`tls.sh pin`, `log-tls.sh pin`, `ssh-ca.sh pin`). Um certificado
  só é aceite se a sua cadeia terminar nessa raiz. Uma CA falsa com os mesmos
  nomes é recusada, e isto é testado.
- **Segredos.** Passwords e chaves são geradas aleatoriamente na instalação,
  ficam em ficheiros só acessíveis ao root (`0600`/`0700`) ou em Docker secrets,
  e nunca estão no repositório.
- **Criptografia atual.**
  - TLS 1.3 em todos os canais.
  - Troca de chaves híbrida pós-quântica: X25519MLKEM768 no TLS e
    `mlkem768x25519-sha256` no SSH.
  - Cifras: AES-256-GCM e ChaCha20-Poly1305.
  - Assinaturas: ECDSA P-384 com SHA-384, e Ed25519 no SSH.
  - Hash: SHA3-256 na integridade.

---

## 5. Integridade da configuração (HMAC-SHA3-256)

> **Resumo.** Cada serviço tem um manifesto com o HMAC-SHA3-256 de cada ficheiro
> de configuração, calculado com uma chave secreta própria. Se alguém alterar um
> ficheiro, ou o próprio manifesto, o serviço recusa arrancar, e a verificação
> feita a cada 60 s regista `INTEGRITY FAIL`.

**Que problema resolve.** O enunciado pede que se detetem alterações não
autorizadas à configuração. Exemplo: um atacante entra numa VM e muda o
`pg_hba.conf` para aceitar ligações de qualquer endereço.

**Porque não basta um hash simples.** Com um hash simples (por exemplo SHA3-256),
o atacante altera o ficheiro, volta a calcular o hash e substitui-o na lista.
Com um **HMAC** isso não é possível: o valor depende de uma chave secreta que o
atacante não tem. Fórmula (RFC 2104):

```
HMAC(K, m) = SHA3-256( (K ⊕ opad) ‖ SHA3-256( (K ⊕ ipad) ‖ m ) )
```

**Como foi implementado** ([`../infra/common/integrity/`](../infra/common/integrity/)):

| Peça | Função |
|---|---|
| `hmac-sha3-256.sh` | HMAC implementado à mão sobre `openssl dgst -sha3-256` (bloco de 136 bytes). Com `openssl -hmac CHAVE`, a chave apareceria na linha de comando, visível em `ps` e em `/proc/<pid>/cmdline`. O resultado é igual ao do `openssl -mac HMAC` |
| `integrity.sh` | `generate` cria o manifesto; `verify` confirma-o. Escreve `INTEGRITY OK n file(s)` ou `INTEGRITY FAIL <ficheiro>` |
| Manifesto | `# cc-integrity v1`, depois uma linha `<hmac> <caminho>` por ficheiro e, no fim, `#END <hmac de todas as linhas anteriores>`. Assim, apagar ou reordenar linhas do manifesto também é detetado |
| Chaves | Uma por serviço, de 256 bits (`/etc/cc/integrity/<svc>.key`, root `0600`). Nos containers são Docker secrets. Se a chave de um serviço for comprometida, os outros não são afetados |
| `entrypoint.sh` + `HEALTHCHECK` | Nos containers (nginx, app, EJBCA), a verificação corre antes de o processo arrancar (se falhar, sai com o código 78) e de 60 em 60 s (se falhar, o container fica `unhealthy`) |
| `vm-install.sh` + `cc-integrity@.timer` | Nos serviços nativos (PostgreSQL, sshd, nftables, rsyslog, Fail2ban), instala os ficheiros como root, gera o manifesto e acrescenta ao serviço um `ExecStartPre=+integrity.sh verify`: se a verificação falhar, o systemd não arranca o serviço. Um timer repete a verificação a cada 60 s |
| `cc-firewall-load` | Na firewall, se a verificação falhar, carrega um conjunto de regras de **LOCKDOWN**, que bloqueia todo o tráfego, e desliga o encaminhamento entre interfaces |

**Alterações legítimas.** Correr `./provision.sh config` nas VMs, ou
`make manifests` nos containers, reinstala os ficheiros e gera um manifesto
novo. Os scripts de certificados (`tls.sh`, `log-tls.sh`, `ssh-ca.sh`)
atualizam o seu próprio manifesto quando instalam um certificado.

**Integridade da base de dados da CA** (`ca-vm/pki/ca-db-integrity.sh`). Um
`UPDATE` direto na base de dados podia "des-revogar" um certificado
comprometido sem mexer em nenhum ficheiro de configuração.
- `seal` calcula o HMAC do estado de todos os certificados e CRLs (impressão
  digital, número de série, estado, data e motivo da revogação). A chave fica no
  host, fora do container.
- `verify` recalcula esse HMAC e compara-o com o guardado.
- Os scripts legítimos da PKI voltam a fazer `seal` depois de cada operação.

O teste 10 do `pki-test` demonstra que uma des-revogação feita por SQL é
detetada.

---

## 6. Firewall VM

> **Resumo.** É o router entre as zonas e a Internet. Bloqueia tudo por defeito,
> deixa passar só os 8 fluxos, rejeita pacotes com endereços falsificados e
> recebe os logs para o Fail2ban. Se a sua configuração for alterada, fica em
> bloqueio total.

Pasta: [`../infra/firewall-vm/`](../infra/firewall-vm/).

- **nftables** (`inet cc_fw`):
  - `forward` com política `drop`, com uma regra por fluxo da tabela da secção 3;
  - `prerouting` com anti-spoofing: um pacote que entra pela DMZ com um endereço
    da zona Internal é descartado;
  - DNAT: 443 → nginx:8443, 80 → nginx:8080 e 22 → sshd da Internal VM;
  - a própria firewall só aceita SSH vindo da Internal VM;
  - um limite de ligações novas ao SSH de 10 por minuto por endereço.
- **Saída temporária para a Internet (`@egress`).** É um conjunto de endereços
  que expiram ao fim de 2 horas e que só podem usar DNS, HTTP(S) e NTP. Serve
  apenas para instalar pacotes. Em funcionamento normal está vazio, e o teste
  da DMZ confirma que `1.1.1.1:443` fica bloqueado.
- **Deteção automática das interfaces.** O `provision.sh` descobre qual
  interface pertence a cada zona pelo endereço IP. Funciona tanto em VMware como
  em VirtualBox.
- **Servidor de logs e Fail2ban**: ver a secção 10.

---

## 7. CA VM: a PKI (EJBCA) e a CA de SSH

> **Resumo.** O EJBCA tem duas CAs: a Root, que fica offline, e a Issuing CA, que
> emite os certificados dos serviços a partir de CSRs. A sua base de dados só
> existe dentro da VM, em 127.0.0.1. Há também uma CA de SSH, independente do
> EJBCA, para os certificados OpenSSH.

Pasta: [`../infra/ca-vm/`](../infra/ca-vm/). Políticas: [`../infra/ca-vm/pki/README.md`](../infra/ca-vm/pki/README.md).

### Hierarquia

- **CC Root CA.** ECDSA P-384, raiz de confiança de toda a organização.
  - Fica **offline**: a chave está no EJBCA, mas desativada (estado 5).
  - O PIN que a ativa está num ficheiro do host, só legível pelo root, e nunca
    é montado no container. Se o EJBCA for comprometido, a raiz não pode ser
    usada.
  - Só é ativada numa "cerimónia" (`root-crl.sh`, ou para assinar a Issuing CA)
    e logo a seguir volta a ficar offline.
- **CC Issuing CA.** Assinada pela Root com `pathLen 0`, ou seja, não pode criar
  outras CAs. Emite os certificados dos serviços. Publica uma CRL nova sempre que
  revoga um certificado, e responde a OCSP.
- **Perfis.**
  - `CC-TLS-Server` e `CC-TLS-Client`: só aceitam chaves ECDSA P-384 (um CSR com
    chave RSA-2048 é recusado, e isto é testado) e têm a utilização da chave
    (EKU) correta para cada caso.
  - `CC-Services`: perfil de entidade com CN, O, C, até 4 nomes DNS e 1 endereço
    IP.

### Scripts (`pki/`)

| Script | Função |
|---|---|
| `setup-ca.sh` (`make pki-setup`) | Cria a Root e a Issuing CA, os perfis e o certificado de administrador (SuperAdmin). No fim põe a Root offline |
| `issue-cert.sh` (`make pki-issue`) | Emite um certificado a partir de um CSR e devolve o certificado e a cadeia |
| `revoke-cert.sh` (`make pki-revoke`) | Revoga um certificado, publica uma CRL nova e o OCSP passa a responder `revoked` |
| `root-crl.sh` | Cerimónia da Root: ativa a raiz, emite a CRL dela e volta a pô-la offline |
| `ca-db-integrity.sh` | Integridade da base de dados da CA (ver a secção 5) |
| `ssh-ca.sh` (`make ssh-ca`, `ssh-sign-user`, `ssh-sign-host`, `ssh-revoke`) | CA de SSH: uma **user CA** e uma **host CA** separadas, ambas Ed25519, com revogação por KRL. Os registos estão protegidos por HMAC. Recusa chaves que não sejam Ed25519, assinar chaves de CA e IDs com caracteres de shell |
| `test-pki.sh` (`make pki-test`) | 42 testes |

**Consola de administração** (porta 8443). Exige o certificado de cliente
SuperAdmin: sem ele, o EJBCA responde "Authorization Denied". Só é acessível
através de um túnel SSH a partir do bastion (fluxo 6).

---

## 8. Internal VM: ORG-DB e SSH

> **Resumo.** A base de dados só fica disponível na rede depois de ter um
> certificado da nossa PKI, e mesmo assim só com TLS 1.3 e só para a app. O SSH
> só aceita certificados assinados pela user CA fixada, no máximo 5 sessões ao
> mesmo tempo, e túneis só para destinos de administração.

Pasta: [`../infra/internal-vm/`](../infra/internal-vm/).

### ORG-DB (PostgreSQL 17, nativo)

- **Sem certificado, não há rede.** O `listen_addresses` e o `ssl` vêm de
  `network.conf`, escrito apenas pelo `tls.sh`.
  - Enquanto não houver um certificado cuja cadeia termine na Root fixada, o
    PostgreSQL só escuta no socket local: não há TCP nem certificado
    auto-assinado.
  - Depois do `tls.sh request`, passa a escutar em `10.30.0.10` com `ssl = on`.
- **TLS.** Só TLS 1.3, com a curva `secp384r1` e a cifra
  `TLS_AES_256_GCM_SHA384`. O `pg_hba.conf` só tem linhas `hostssl` com
  `scram-sha-256`, e `hostnossl … reject`.
- **Acesso.** Só a partir de `10.20.0.10`, a app, com dois utilizadores:
  - `app_rw` pode escrever (`INSERT`);
  - `app_ro` só pode ler. Um `INSERT` dá *permission denied*, e isto é testado.
- **`allow_alter_system = off`.** Um superutilizador da base de dados não
  consegue desligar o TLS através de `postgresql.auto.conf`, que é um ficheiro
  fora da verificação de integridade.
- **`tls.sh`.**
  - A chave e o CSR são gerados na VM.
  - O certificado é assinado na CA VM por SSH (fluxo 7).
  - Antes de o instalar, o script verifica a cadeia até à Root fixada, o nome
    `db.cc.local`, o IP e a utilização da chave.

### SSH (OpenSSH, nativo)

- **Só certificados.**
  - `TrustedUserCAKeys` contém a user CA fixada e `AuthorizedPrincipalsFile`
    exige o principal `admin`.
  - O servidor apresenta um **certificado de host**, por isso os clientes
    confiam na host CA (`@cert-authority`) e não perguntam "confia nesta chave?"
    na primeira ligação.
  - Os certificados revogados estão numa KRL (`RevokedKeys`).
  - Não aceita passwords nem login como root.
- **Criptografia.** Troca de chaves `mlkem768x25519-sha256` (pós-quântica).
  Cifras: `chacha20-poly1305` e `aes256-gcm`. Algoritmo de chave: só Ed25519.
- **Máximo de 5 sessões em simultâneo, contando todos os utilizadores.**
  - Um contador chamado pelo PAM (`cc-ssh-maxsessions`) conta as sessões SSH
    registadas no `systemd-logind`.
  - `MaxSessions 1` impede várias sessões dentro de uma só ligação.
  - Não se usou o `pam_limits maxsyslogins` do plano original: no Debian 13 conta
    também a sessão `systemd --user`, e uma sessão recusada não é fechada.
- **Túneis.** Só `-L`/`-W` para os destinos de `PermitOpen` (EJBCA 8443 e o SSH
  das outras VMs). `-R`, agent forwarding e X11 estão desligados.
- **Bootstrap.** Durante 24 h após a instalação, a chave simples do admin só
  serve para imprimir o seu certificado. Depois corre-se
  `ssh-ca.sh bootstrap off`, e daí em diante só entra quem tiver certificado.

---

## 9. DMZ VM: nginx, WAF e aplicação web

> **Resumo.** O nginx termina o TLS 1.3, filtra os pedidos com o WAF e limita o
> ritmo de pedidos. A app só escuta em 127.0.0.1, exige password e código TOTP,
> e liga-se à base de dados com TLS 1.3, verificando o certificado e as CRLs.

Pasta: [`../infra/dmz-vm/`](../infra/dmz-vm/).

### nginx (container, rede da VM)

- Porta **8443**: HTTPS só com TLS 1.3.
  - Cifras: AES-256-GCM e ChaCha20.
  - Troca de chaves: X25519MLKEM768, depois X25519, depois secp384r1. Um
    cliente que só ofereça P-256 é recusado.
  - Sem *session tickets* nem 0-RTT.
- Porta 8080: só redireciona para HTTPS.
- **Certificado** de `www.cc.local`, emitido pela CC Issuing CA, com **OCSP
  stapling**: o nginx envia ao cliente a resposta OCSP do EJBCA junto com o
  certificado.
- **Cabeçalhos de segurança.** HSTS, `Content-Security-Policy: default-src
  'none'`, `X-Frame-Options`, `nosniff`, `Referrer-Policy` e `server_tokens off`.
- **ModSecurity v3 + OWASP CRS 4** (nível de paranoia 1, a bloquear): rejeita SQL
  injection, XSS, path traversal e scanners como o sqlmap. Uma password com
  aspas não é bloqueada por engano, e isto é testado.
- **Limites de pedidos.** `POST /login`: 10 por minuto. Site inteiro: 20 por
  segundo.

### Aplicação (Node.js / Express 5, container)

- Escuta só em `127.0.0.1:3000`, por isso só o nginx lhe chega.
- **Login.** Password com Argon2id (64 MiB, 3 iterações, 4 vias) e um código
  TOTP (RFC 6238).
  - Cada código TOTP só pode ser usado uma vez.
  - Os segredos TOTP estão cifrados com AES-256-GCM.
  - Há uma única mensagem de erro para password errada, código errado ou
    utilizador inexistente. Para um utilizador inexistente, a app verifica na
    mesma um hash Argon2id, de modo que o tempo de resposta não revela que nomes
    de utilizador existem.
- **Sessão.** Cookie `__Host-`, `Secure`, `HttpOnly`, `SameSite=Strict`, e um
  token CSRF em todos os formulários.
- **Papéis.**
  - *editor* (a alice) usa o `app_rw` e pode publicar.
  - *reader* (o bob) usa o `app_ro` e só pode ler. Ao tentar publicar recebe
    `403`.
- **Ligação à base de dados.** TLS 1.3 com `verify-full`: verifica a cadeia até
  à CC Root CA e o nome `db.cc.local`, e consulta as CRLs.
  - As CRLs são atualizadas de hora a hora (`cc-crl.timer`).
  - Com `SIGHUP`, a app recarrega certificados e CRLs sem reiniciar.
- **Utilizadores.** Criam-se com `node cli.js add-user <nome> editor|reader`. O
  comando mostra o segredo TOTP, ou o URI `otpauth://`, uma única vez.

---

## 10. Canal de logs e Fail2ban

> **Resumo.** A DMZ, a Internal e a CA VM enviam os seus logs de segurança para a
> firewall por RELP sobre TLS 1.3, com autenticação mútua por certificados do
> EJBCA. Na firewall, o Fail2ban lê-os e bane os endereços que falham o login
> repetidamente.

- **Transporte.** RELP (`rsyslog-relp`) sobre TLS 1.3, na porta 6514.
  - O RELP confirma cada mensagem, e o remetente guarda-a numa fila em disco até
    receber essa confirmação. Nada se perde nem se duplica quando a firewall
    reinicia. (Com syslog simples sobre TLS, os testes mostraram perdas.)
- **Autenticação mútua.**
  - O servidor tem o certificado `log.cc.local`.
  - Cada cliente tem o seu: `dmz.cc.local`, `internal.cc.local` e `ca.cc.local`.
  - O servidor só aceita clientes cujo certificado termine na cadeia CC e cujo
    nome esteja em `permittedPeer`. Assim, ninguém consegue injetar linhas para
    fazer o Fail2ban banir um endereço inocente.
- **Organização dos logs.** Cada mensagem é guardada em
  `/var/log/cc/<endereço de origem>/<programa>.log`. A pasta é escolhida pelo
  endereço da ligação, e não pelo nome que a mensagem diz ter, por isso uma VM
  não consegue escrever nos ficheiros de outra.
- **Fail2ban**, com 4 regras (jails):

  | Jail | O que conta como falha | Ban |
  |---|---|---|
  | `cc-sshd` | Falhas de autenticação SSH | 3 falhas em 10 min → 30 min, com duração crescente |
  | `cc-app-login` | `LOGIN FAIL` da app (password, TOTP ou utilizador desconhecido) | 3 em 10 min → 30 min |
  | `cc-nginx-login-limit` | Pedidos ao login bloqueados pelo limite do nginx | 3 em 10 min → 30 min |
  | `cc-nginx-modsecurity` | Pedidos bloqueados pelo WAF | 5 → 30 min |

  - O ban é aplicado no nftables (`inet f2b-table`, no hook `forward`) e corre
    antes das regras da firewall.
  - As redes das zonas nunca são banidas.
  - Os filtros ignoram endereços injetados no nome de utilizador ou no caminho
    do pedido.

---

## 11. Certificados emitidos

| Certificado | Onde é usado | Emitido por | Validade |
|---|---|---|---|
| `www.cc.local` (servidor) | nginx, DMZ VM | CC Issuing CA | 1 ano |
| `db.cc.local` + IP `10.30.0.10` (servidor) | ORG-DB, Internal VM | CC Issuing CA | 1 ano |
| `log.cc.local` (servidor) | rsyslog, Firewall VM | CC Issuing CA | 1 ano |
| `dmz.cc.local`, `internal.cc.local`, `ca.cc.local` (cliente) | rsyslog nas três VMs | CC Issuing CA | 1 ano |
| SuperAdmin (cliente) | Consola de administração do EJBCA | ManagementCA do EJBCA | – |
| Host `internal-vm` (`ssh.cc.local`, `10.30.0.10`) | sshd, Internal VM | SSH host CA | 1 ano |
| Utilizador `admin` | Cliente SSH do administrador | SSH user CA | 30 dias |

Em todos os casos, a chave privada foi gerada na máquina que a usa. Só o CSR, ou
a chave pública no caso do SSH, passou pela CA.

---

## 12. Testes e evidências

> **Resumo.** Os 10 conjuntos de testes automáticos dão **273 passados e 0
> falhados**. Os resultados completos estão em
> [`evidence/2026-12-11/`](evidence/2026-12-11/).

| Ficheiro | Onde corre | Resultado | O que demonstra |
|---|---|---|---|
| `ca-pki-test.txt` | CA VM (`make pki-test`) | 42/42 | Root offline, PIN fora do container, EJBCA-DB só local, emissão a partir de CSR, chave RSA recusada, OCSP e CRL, revogação, des-revogação por SQL detetada, consola só com certificado, CA de SSH |
| `internal-test.txt` | Internal VM (`test.sh`) | 56/56 | Integridade (detetar e recusar arranque), utilizadores de leitura e escrita, TLS 1.3 (TLS 1.2 e ligações sem TLS recusados), raiz fixada e CA falsa recusada, `ALTER SYSTEM` desligado, SSH só com certificados, limite de sessões, CA de SSH falsa detetada |
| `dmz-test.txt` | DMZ VM (`make test`) | 29/29 | Integridade dos containers, app só em 127.0.0.1, TLS 1.3 com ML-KEM, CRLs, segmentação de rede, sem acesso à Internet, privilégios mínimos |
| `web-test.txt` | Mac (`test-web.sh`) | 36/36 | TLS e OCSP stapling, cabeçalhos, login com password e TOTP, código de uso único, papéis, CSRF, ligação da app à base de dados por TLS 1.3, WAF, limite de pedidos |
| `ssh-test.txt` | Mac (`test-ssh.sh`) | 24/24 | Bootstrap, certificado de host (sem confiar na primeira ligação), troca de chaves pós-quântica, recusas, `PermitOpen`, limite de 5 sessões |
| `logs-*.txt` | As 4 VMs (`test-logs.sh`) | 11 + 13 + 11 + 51 | Canal de logs com TLS 1.3, autenticação mútua, mensagens recebidas, filtros e bans do Fail2ban no nftables |
| `perf-web.txt` | Mac (`perf-web.sh`) | Medições | Ver a secção 13 |

---

## 13. Desempenho e custo das medidas de segurança

> **Resumo.** O que mais pesa é o handshake TLS, e só acontece uma vez por
> ligação: cerca de 6 ms. A troca de chaves pós-quântica custa cerca de 0,5 ms a
> mais do que a X25519, e é mais rápida do que a P-384. O Argon2id torna o login
> mais lento de propósito (cerca de 85 ms), e por isso o login tem limites de
> pedidos e o Fail2ban.

Medido a partir do Mac (`perf-web.txt`), com 50 amostras por cenário. Valores
em medianas:

| Cenário | Handshake TCP + TLS | Pedido completo |
|---|---|---|
| Ligação nova, TLS 1.3 + **X25519MLKEM768** | 6,11 ms | 12,61 ms |
| Ligação nova, TLS 1.3 + X25519 | 5,59 ms | 11,45 ms |
| Ligação nova, TLS 1.3 + secp384r1 | 7,04 ms | 13,11 ms |
| Mesma ligação (keep-alive), pedidos seguintes | – | 1,40 ms |
| Login com password errada (Argon2id) | – | 85,2 ms (o GET do formulário: 12,4 ms) |

**Conclusões:**
- O TLS é pago por ligação. Com keep-alive, que é o que os browsers fazem, cada
  pedido custa cerca de 1,4 ms, contra 12 ms com uma ligação nova.
- A troca de chaves pós-quântica não tem custo relevante: fica a cerca de 0,5 ms
  da X25519 e abaixo da P-384. O custo real é um ClientHello maior.
- O Argon2id usa 64 MiB e dezenas de ms por cada verificação de password. É o
  objetivo, porque torna caro tentar adivinhar passwords. Mas também torna o
  login um alvo fácil para esgotar recursos, e por isso tem o seu próprio limite
  de pedidos e o Fail2ban.
- Medições feitas dentro da VM, sem passar pela rede, com a app sem TLS como
  referência e o consumo de CPU e memória:
  [`../infra/dmz-vm/README.md`](../infra/dmz-vm/README.md), secção "Performance".

---

## 14. Instalação no laboratório: problemas encontrados e soluções

> **Resumo.** O laboratório corre em VMware Fusion, num Mac com Apple Silicon:
> 4 VMs Debian 13 arm64. A maior parte dos problemas foi de rede durante a
> instalação. Cinco foram erros no código, que foram corrigidos.

**Ambiente.**
- O Mac faz de "Internet" e chega à firewall pelo NAT do Fusion
  (`172.16.164.143`).
- As redes CA, DMZ e Internal são redes personalizadas do Fusion, sem NAT, sem
  DHCP e sem ligação ao Mac.
- O código chegou às VMs isoladas através de um `git bundle`, um único ficheiro
  com o repositório, copiado por SSH. Não se usaram pastas partilhadas, que
  contornariam a firewall.
- O administrador usa atalhos SSH (`cc-internal`, `cc-ca`, `cc-dmz`, `cc-fw`),
  todos a passar pelo bastion.

**Problemas e soluções:**

| Problema | Causa | Solução |
|---|---|---|
| As VMs clonadas tinham a mesma identidade | O `machine-id` e as chaves SSH vieram copiados da VM base | Gerar um `machine-id` novo e chaves SSH novas em cada clone |
| Não havia DNS | A rede onde o Mac estava bloqueia DNS externo (`1.1.1.1`) | Usar o DNS do NAT do Fusion: `172.16.164.2` |
| Rota `169.254.x.x` e `resolv.conf` vazio | O `dhcpcd` da instalação inicial continuava a correr | Parar o `dhcpcd`, definir o `resolv.conf` à mão e reiniciar |
| O `admin` não conseguia entrar por SSH, mesmo com a chave certa | Com `UsePAM no`, o OpenSSH trata uma conta de password bloqueada (`passwd -l`) como bloqueada por completo | `usermod -p '*'`. A configuração nova usa `UsePAM yes` |
| A sessão SSH caiu durante a instalação | O Fail2ban da configuração antiga baniu a Internal VM depois de três passwords erradas | `fail2ban-client unban`. A configuração nova nunca bane as zonas |
| As VMs perderam o acesso à Internet a meio da instalação | Voltar a carregar as regras da firewall apaga o conjunto `@egress` | Voltar a adicionar o endereço ao `@egress` depois de cada provision da firewall |

**Erros no código, corrigidos e enviados para o repositório:**

| Commit | Erro | Correção |
|---|---|---|
| `7e543cd` | O `provision.sh` das 4 VMs parava na validação do rsyslog, porque os certificados de logs só se criam depois | Aceitar apenas a falta desses ficheiros. Qualquer outro erro de configuração continua a parar o script |
| `1fd85b0` | O EJBCA recusava o certificado do servidor de logs com 3 IPs, porque o perfil `CC-Services` só aceita 1 | Usar só o nome `log.cc.local`. Os clientes ligam-se por nome e verificam-no |
| `edddc04` | Teste da DMZ: depois do teste "o nginx recusa arrancar", os testes seguintes corriam com o nginx ainda em baixo | Reiniciar o nginx e esperar até estar a correr |
| `e4d23da` | Teste do SSH: a mensagem de recusa contém "in" (`admin@…`), e o teste tomava-a por um login bem-sucedido | Comparar a resposta exata |
| `ef561ed` | Teste dos logs: em TLS 1.3, a recusa de um cliente sem certificado chega depois do handshake, e o teste fechava a ligação antes de a receber | Esperar 1 s pela resposta |

Antes disso, também se corrigiram três falsos FAIL no `pki-test`:
- o `grep -q` com `pipefail` falhava mesmo quando encontrava o texto;
- o teste procurava os logs do PostgreSQL no journal, onde não estão;
- o teste da Root offline passou a verificar o estado da CA na base de dados, em
  vez de procurar uma mensagem do CLI.

---

## 15. Compromissos e limitações conhecidas

- **O nginx e a app partilham o IP da DMZ VM** (`network_mode: host`). Por isso a
  firewall não os distingue e o fluxo 4 é filtrado por VM, não por container. A
  base de dados continua protegida porque exige, além disso, a password do
  utilizador da app e TLS.
- **As chaves das CAs estão em tokens de software do EJBCA**, protegidas por PIN,
  e não num HSM. A Root mitiga isto ficando offline, com o PIN fora do container.
- **Saída para a Internet durante a instalação** (`@egress`). É temporária
  (2 h), limitada a DNS, HTTP(S) e NTP, e fica vazia em funcionamento normal.
- **Impressões digitais lidas por SSH.** No laboratório, as impressões digitais
  das CAs foram por vezes lidas por SSH e coladas na outra VM. Em produção
  devem ser lidas na consola da CA VM e escritas à mão, sem dependerem da rede.
- **A DMZ VM não chega à CA VM por SSH**, por desenho. Os CSRs do nginx e dos
  logs da DMZ passam pelo administrador (`scp -3` a partir do Mac, ou a partir
  do bastion).
- **O perfil `CC-Services` só aceita 1 IP** no certificado. Chega para os
  serviços atuais. Um serviço com vários IPs precisaria de mais campos
  `IPADDRESS` no `ProfileGen.java`.

---

## 16. Mapa do repositório

```
Docs/
  README.md                ← este documento
  ATAQUES.md               red team: plano, resultados e mitigações dos ataques
  diagram/                 diagrama da arquitetura e dos fluxos (drawio, png, svg, pdf)
  evidence/2026-12-11/     resultados dos testes e do desempenho
  *.pdf                    enunciados e relatório do Assignment #1
infra/
  README.md                visão geral, tabela de fluxos
  INSTALL.md               instalação passo a passo (VMware Fusion)
  INSTALL-virtualbox.md    o mesmo em VirtualBox
  common/integrity/        HMAC-SHA3-256: hmac-sha3-256.sh, integrity.sh, entrypoint.sh,
                           vm-install.sh, systemd/cc-integrity@.{service,timer}
  attacks/                 red team: 00-recon, 10-mitm, 20-web-bruteforce, 30-web-scan,
                           40-ssh-bruteforce, fw-evidence (consola da firewall), run-all
  common/logging/          log-tls.sh (certificados de logs), test-logs.sh
  firewall-vm/             nftables, Fail2ban, servidor rsyslog, provision.sh
  ca-vm/                   EJBCA (container) + EJBCA-DB, pki/ (scripts da PKI e da CA de SSH)
  internal-vm/             ORG-DB, sshd, tls.sh, ssh-ca.sh, test.sh, test-ssh.sh
  dmz-vm/                  nginx + ModSecurity, app (images/app/src), scripts/ (tls.sh,
                           test-base.sh, test-web.sh, perf-web.sh)
```
