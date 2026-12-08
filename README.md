# IR Toolkit — Resposta a Incidentes em Endpoints Windows

Ferramenta em **PowerShell** para triagem e coleta de evidências em estações Windows durante um incidente de segurança. Roda localmente, por menu interativo, e é **somente leitura**: não isola a rede, não encerra processos e não apaga nada no endpoint.

Desenvolvida em sprints, cobre o fluxo de investigação do começo ao fim: coleta, análise, timeline e pacote de evidências com integridade comprovada por hash.

## Módulos

| Módulo | O que faz |
|---|---|
| Inventário e triagem rápida | Sistema, contas locais, processos, tarefas agendadas, instalações MSI, eventos do PowerShell |
| Análise de processos | Processo pai, usuário, linha de comando, SHA-256, assinatura Authenticode e indicadores como `-EncodedCommand`, `IEX` e `DownloadString` |
| Rede | Conexões TCP, portas em escuta, endpoints UDP, configuração IP e cache DNS, com o processo dono de cada conexão |
| Persistência | Serviços, tarefas agendadas, chaves Run/RunOnce, pastas Startup e assinaturas permanentes WMI |
| Evidências em arquivos | Inventário com SHA-256, tipo real pelo cabeçalho, Mark of the Web (origem do download), dupla extensão, caractere RTLO e preservação de cópias com manifesto |
| Logs de eventos | Logons (4624/4625/4648), RDP, criação e alteração de contas, serviços e tarefas criados, limpeza de logs (1102/104), com registro da cobertura real de cada log |
| Defender e postura | Estado do Microsoft Defender, histórico de detecções, exclusões suspeitas, firewall, UAC, RDP/NLA, WDigest, LSA, SMBv1, BitLocker e Secure Boot |
| Fechamento | Timeline consolidada, manifesto SHA-256 do workspace, relatório HTML/JSON e pacote `.zip` com hash próprio |

## Como usar

```powershell
# PowerShell como Administrador (amplia a cobertura da coleta)
Set-ExecutionPolicy -Scope Process Bypass
.\IR_Toolkit.ps1
```

Cada execução cria uma pasta de incidente (`INC-<data>-<host>`) com as evidências organizadas por tipo.

## Princípios

- **Somente leitura no endpoint:** grava apenas na pasta do incidente.
- **Cadeia de custódia:** hash do original e da cópia em cada evidência preservada, mais o hash do pacote final.
- **Seguro em máquina de usuário real:** limites de varredura, sem download de arquivos que estão só na nuvem e leitura sem bloquear arquivos abertos.
- **Achado não é veredito:** os indicadores são pistas de triagem e precisam de validação do analista.

Compatível com Windows PowerShell 5.1 e PowerShell 7.

## Aviso

Use somente em equipamentos que você tem autorização para investigar. O pacote de evidências pode conter dados pessoais e deve ser tratado como confidencial.

## Licença

MIT
