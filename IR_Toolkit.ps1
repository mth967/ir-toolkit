#requires -Version 5.1
<#
.SYNOPSIS
    IR Toolkit - Windows Endpoint Incident Response (local, interactive).
.DESCRIPTION
    Sprint 8: retains Sprints 1-4 and adds:
    - Sprint 5: file inventory, SHA256, triage heuristics, preserved copies and evidence manifest.
    - Sprint 6: event log investigation (logons, accounts, services, tasks, log clearing, RDP).
    - Sprint 7: Microsoft Defender and security posture (read-only).
    - Sprint 8: consolidated timeline, workspace hash manifest and evidence package.
    Retains the Sprint 1 base and its existing collection modules.
    Compatible with Windows PowerShell 5.1 and PowerShell 7 on Windows.
.NOTES
    Run in an authorized environment. Start PowerShell as Administrator for
    the broadest collection coverage. This build is collection/triage only. It does NOT isolate, remediate,
    delete, quarantine, or modify endpoint security settings.
#>


<#
DOCUMENTAÇÃO DIDÁTICA DO CÓDIGO
Este arquivo foi comentado para estudo e manutenção. Os comentários explicam intenção,
fluxo, entradas/saídas, efeitos colaterais e limites de interpretação. Eles não substituem
testes no Windows nem validação do analista durante um incidente.

MODELO DE EXECUÇÃO
1. O script inicializa variáveis globais da sessão em $script:IR.
2. Start-IRToolkit valida o ambiente e cria o diretório do incidente.
3. O operador escolhe módulos no menu; cada módulo coleta dados e grava evidências.
4. Add-IRFinding registra resumos; Export-IRSessionReport consolida os resultados.

SEGURANÇA E LIMITES
- A versão atual é de coleta/triagem: não isola rede, não encerra processos e não apaga arquivos.
- Execute apenas em endpoints sob autorização. Para cobertura maior, use sessão elevada.
- Arquivos de evidência podem conter dados pessoais, caminhos internos e argumentos sensíveis.
- Achado, indicador, assinatura ausente ou ausência de resultados não equivale a veredito.
- Preserve o arquivo original e teste primeiro em máquina/laboratório autorizado.
#>

# StrictMode detecta referências inválidas a variáveis/propriedades e ajuda a revelar bugs.
# A versão 2.0 mantém compatibilidade com Windows PowerShell 5.1.
Set-StrictMode -Version 2.0
# Continue permite que erros não terminantes não interrompam toda a sessão;
# cada coleta crítica deve tratar suas próprias falhas quando possível.
$ErrorActionPreference = 'Continue'


<#
GUIA RÁPIDO DE SINTAXE POWERSHELL USADA NESTE ARQUIVO
- $script:Nome: variável no escopo do script; as funções conseguem compartilhar esse estado.
- @(...): força a saída a ser tratada como array, inclusive quando há zero ou um item.
- $_: objeto atual recebido pelo pipeline ou pela instrução catch.
- |: pipeline; a saída de um comando vira entrada do próximo.
- [PSCustomObject]@{...}: cria um objeto com propriedades nomeadas para exportação e consulta.
- try/catch: captura erros terminantes; -ErrorAction Stop faz certos cmdlets entrarem no catch.
- -ErrorAction SilentlyContinue: suprime mensagens de erro; use com cuidado porque pode ocultar limitações.
- Out-Null: descarta a saída de um comando quando só nos interessa seu efeito colateral.
- Join-Path: combina caminhos sem concatenar barras manualmente.
- LiteralPath: trata caracteres especiais do caminho como literais, evitando interpretação de curingas.
- ConvertTo-Json / Export-Csv: serializam objetos; JSON preserva melhor hierarquia e CSV facilita filtros tabulares.
- Get-CimInstance: consulta classes CIM/WMI do Windows; o resultado depende de permissões e disponibilidade.
- Get-WinEvent: consulta logs de eventos; retenção, auditoria habilitada e ACLs determinam o que existe para coletar.

COMO LER UM MÓDULO
1. Leia o bloco .FUNÇÃO para entender objetivo, entradas, saídas e limitações.
2. Localize a coleta principal (Get-CimInstance, Get-WinEvent, Get-ChildItem etc.).
3. Observe como os resultados são transformados em PSCustomObject.
4. Confira Save-IRObject para saber onde os dados são gravados.
5. Confira Add-IRFinding para entender o resumo exibido no relatório.

CONVENÇÃO DE EVIDÊNCIAS
Os caminhos passados a Save-IRObject são relativos à pasta do incidente. Por exemplo,
'Processes\RunningProcesses.json' é gravado dentro do workspace da sessão, não na pasta
de onde o .ps1 foi executado. Isso mantém cada execução organizada por IncidentId.
#>

# CONFIGURAÇÃO GLOBAL DA SESSÃO
# $script:IR é compartilhado entre funções deste arquivo. Mantém estado do incidente,
# caminhos de saída, versão, privilégios e a lista central de achados.
# Ordered mantém a ordem das propriedades ao inspecionar/serializar o objeto.
# ------------------------------ CONFIGURATION ------------------------------

$script:IR = [ordered]@{
    Name          = 'IR Toolkit'
    Version       = '0.8.0'
    Sprint        = '8'
    RootPath      = $PSScriptRoot
    IncidentPath  = $null
    IncidentId    = $null
    LogPath       = $null
    MetadataPath  = $null
    IsAdmin       = $false
    PSVersion     = $PSVersionTable.PSVersion.ToString()
    StartedAt     = Get-Date
    Findings      = [System.Collections.Generic.List[object]]::new()
    # Sprint 5: guarda o último inventário de arquivos da sessão para que o operador
    # possa preservar itens marcados para revisão sem refazer a varredura.
    LastFileInventory = @()
    # Sprint 5: manifesto das cópias preservadas nesta sessão (EV-0001, EV-0002...).
    EvidenceManifest  = [System.Collections.Generic.List[object]]::new()
}

# FUNÇÕES REUTILIZÁVEIS: interface, log, validação, diretórios e persistência.
# Cada módulo usa estas rotinas para manter comportamento e formato consistentes.
# ------------------------------ BASE: UTILITIES ----------------------------

<#
.FUNÇÃO: Write-IRBanner
.OBJETIVO: Apresenta a identidade visual do toolkit no terminal.
.COMO FUNCIONA: Não recebe parâmetros e não retorna objeto. Limpa a tela com Clear-Host e escreve título, versão e sprint usando cores. Clear-Host afeta apenas a apresentação; não altera dados do endpoint.
#>
function Write-IRBanner {
    Clear-Host
    Write-Host ''
    Write-Host '  ================================================================' -ForegroundColor DarkCyan
    Write-Host '       IR TOOLKIT  |  WINDOWS ENDPOINT INCIDENT RESPONSE' -ForegroundColor Cyan
    Write-Host ("       Version {0}  |  Sprint {1}  |  Local / Offline-first" -f $script:IR.Version, $script:IR.Sprint) -ForegroundColor Gray
    Write-Host '  ================================================================' -ForegroundColor DarkCyan
    Write-Host ''
}

<#
.FUNÇÃO: Write-IRLog
.OBJETIVO: Centraliza o registro de mensagens operacionais.
.COMO FUNCIONA: Recebe Message obrigatório e Level limitado a INFO, WARN, ERROR ou SUCCESS. Cria timestamp local, monta uma linha padronizada, tenta acrescentá-la ao arquivo de log quando LogPath já existe e também a exibe no terminal. Falha de gravação não deve interromper a investigação. O log registra ações do toolkit, não é um log de auditoria inviolável.
#>
function Write-IRLog {
    param(
        [Parameter(Mandatory=$true)][string]$Message,
        [ValidateSet('INFO','WARN','ERROR','SUCCESS')][string]$Level = 'INFO'
    )

    $timestamp = Get-Date -Format 'yyyy-MM-dd HH:mm:ss.fff'
    $line = "[{0}] [{1}] {2}" -f $timestamp, $Level, $Message

    if ($script:IR.LogPath) {
        try { Add-Content -LiteralPath $script:IR.LogPath -Value $line -Encoding UTF8 -ErrorAction Stop }
        catch { Write-Warning ("Não foi possível gravar no log: {0}" -f $_.Exception.Message) }
    }

    $color = switch ($Level) {
        'WARN'    { 'Yellow' }
        'ERROR'   { 'Red' }
        'SUCCESS' { 'Green' }
        default   { 'Gray' }
    }
    Write-Host $line -ForegroundColor $color
}

<#
.FUNÇÃO: Test-IRAdministrator
.OBJETIVO: Verifica se o processo atual está elevado como Administrador.
.COMO FUNCIONA: Obtém a identidade Windows do usuário, cria um principal e consulta a função administrativa. Retorna Boolean. O bloco catch retorna false caso a consulta falhe. Ser administrador amplia a visibilidade, mas não garante acesso a todos os processos, arquivos ou logs.
#>
function Test-IRAdministrator {
    try {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = [Security.Principal.WindowsPrincipal]::new($identity)
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    catch {
        return $false
    }
}

<#
.FUNÇÃO: Test-IRWindows
.OBJETIVO: Confirma se o ambiente de execução é Windows.
.COMO FUNCIONA: Consulta a variável de ambiente OS e compara com Windows_NT. Retorna Boolean. A verificação é simples e serve como barreira inicial; não substitui validação de versão/build do Windows.
#>
function Test-IRWindows {
    return ($env:OS -eq 'Windows_NT')
}

<#
.FUNÇÃO: New-IRIncidentWorkspace
.OBJETIVO: Cria a pasta de trabalho isolada para armazenar os artefatos de uma sessão.
.COMO FUNCIONA: Recebe BasePath opcional; se vazio, usa ProgramData\IR_Toolkit\Incidents. Gera identificador com data/hora e hostname sanitizado, define IncidentPath e cria subpastas padronizadas. Em sucesso configura LogPath e MetadataPath e retorna true; em erro mostra a exceção e retorna false. A criação de diretórios é uma alteração local intencional. Garanta ACLs adequadas e espaço disponível.
#>
function New-IRIncidentWorkspace {
    param([string]$BasePath)

    if ([string]::IsNullOrWhiteSpace($BasePath)) {
        $BasePath = Join-Path $env:ProgramData 'IR_Toolkit\Incidents'
    }

    $timestamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $computer = ($env:COMPUTERNAME -replace '[^A-Za-z0-9_-]', '_')
    $script:IR.IncidentId = "INC-{0}-{1}" -f $timestamp, $computer
    $script:IR.IncidentPath = Join-Path $BasePath $script:IR.IncidentId

    $folders = @(
        'Logs','SystemInfo','Processes','Network','Persistence',
        'Files','Events','Defender','Timeline','Reports','Evidence'
    )

    try {
        New-Item -ItemType Directory -Path $script:IR.IncidentPath -Force -ErrorAction Stop | Out-Null
        foreach ($folder in $folders) {
            New-Item -ItemType Directory -Path (Join-Path $script:IR.IncidentPath $folder) -Force -ErrorAction Stop | Out-Null
        }
        $script:IR.LogPath = Join-Path $script:IR.IncidentPath 'Logs\IR_Toolkit.log'
        $script:IR.MetadataPath = Join-Path $script:IR.IncidentPath 'Metadata.json'
        return $true
    }
    catch {
        Write-Host ("Falha ao criar diretório do incidente: {0}" -f $_.Exception.Message) -ForegroundColor Red
        return $false
    }
}

<#
.FUNÇÃO: Get-IRSystemInformation
.OBJETIVO: Coleta contexto básico do endpoint para contextualizar as demais evidências.
.COMO FUNCIONA: Consulta sistema operacional, computador, BIOS e configuração IP usando CIM e Get-NetIPConfiguration. Converte os resultados em um PSCustomObject com hostname, domínio, fabricante, modelo, usuário, privilégios, PowerShell, sistema operacional, boot, serial BIOS e interfaces de rede. Falhas na consulta de rede são representadas como CollectionError. Dados como serial e IP podem ser sensíveis; proteja a pasta do incidente.
#>
function Get-IRSystemInformation {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction SilentlyContinue
    $computer = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction SilentlyContinue
    $bios = Get-CimInstance -ClassName Win32_BIOS -ErrorAction SilentlyContinue
    $ipConfig = @()

    try {
        $ipConfig = Get-NetIPConfiguration -ErrorAction Stop | ForEach-Object {
            [PSCustomObject]@{
                InterfaceAlias = $_.InterfaceAlias
                IPv4Address    = (@($_.IPv4Address | ForEach-Object { $_.IPAddress }) -join ', ')
                IPv6Address    = (@($_.IPv6Address | ForEach-Object { $_.IPAddress }) -join ', ')
                IPv4Gateway    = (@($_.IPv4DefaultGateway | ForEach-Object { $_.NextHop }) -join ', ')
                DNSServers     = (@($_.DNSServer.ServerAddresses) -join ', ')
            }
        }
    }
    catch {
        $ipConfig = @([PSCustomObject]@{ CollectionError = $_.Exception.Message })
    }

    [PSCustomObject]@{
        CollectedAt       = (Get-Date).ToString('o')
        ComputerName      = $env:COMPUTERNAME
        Domain            = if ($computer) { $computer.Domain } else { $null }
        Manufacturer      = if ($computer) { $computer.Manufacturer } else { $null }
        Model             = if ($computer) { $computer.Model } else { $null }
        CurrentUser       = [Security.Principal.WindowsIdentity]::GetCurrent().Name
        IsAdministrator   = $script:IR.IsAdmin
        PowerShellVersion = $PSVersionTable.PSVersion.ToString()
        PSEdition         = $PSVersionTable.PSEdition
        OS                = if ($os) { $os.Caption } else { $null }
        OSVersion         = if ($os) { $os.Version } else { $null }
        BuildNumber       = if ($os) { $os.BuildNumber } else { $null }
        LastBoot          = if ($os) { $os.LastBootUpTime } else { $null }
        BIOSSerial        = if ($bios) { $bios.SerialNumber } else { $null }
        Network           = @($ipConfig)
    }
}

<#
.FUNÇÃO: Save-IRObject
.OBJETIVO: Persiste dados coletados em JSON, CSV ou TXT dentro da pasta do incidente.
.COMO FUNCIONA: Recebe InputObject, caminho relativo e formato validado. Resolve destino, cria diretório pai se necessário e usa ConvertTo-Json, Export-Csv ou Out-String/Set-Content. Retorna o caminho em sucesso e null em falha, registrando o erro. JSON usa profundidade 8 para preservar objetos aninhados. CSV é tabular e pode achatar ou serializar listas. A função não calcula hash do arquivo de evidência nem torna a gravação imutável.
#>
function Save-IRObject {
    param(
        # AllowEmptyCollection/AllowNull: parâmetros Mandatory recusam coleção vazia por padrão.
        # Sem isso, um módulo sem resultados (ex.: nenhum evento encontrado) falharia aqui,
        # antes de exibir a tabela e registrar o achado. Coleta vazia também é evidência.
        [Parameter(Mandatory=$true)][AllowEmptyCollection()][AllowNull()]$InputObject,
        [Parameter(Mandatory=$true)][string]$RelativePath,
        [ValidateSet('json','csv','txt')][string]$Format = 'json'
    )

    $destination = Join-Path $script:IR.IncidentPath $RelativePath
    $parent = Split-Path -Parent $destination
    if (!(Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }

    try {
        switch ($Format) {
            'json' {
                # Coleção vazia ou nula: grava '[]' explicitamente. Pelo pipeline, uma coleção
                # vazia não gera saída e o arquivo ficaria vazio (JSON inválido para releitura).
                if ($null -eq $InputObject -or (($InputObject -is [System.Collections.IEnumerable]) -and ($InputObject -isnot [string]) -and @($InputObject).Count -eq 0)) {
                    Set-Content -LiteralPath $destination -Value '[]' -Encoding UTF8
                }
                else {
                    $InputObject | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $destination -Encoding UTF8
                }
            }
            'csv' {
                @($InputObject) | Export-Csv -LiteralPath $destination -NoTypeInformation -Encoding UTF8
            }
            'txt' {
                $InputObject | Out-String -Width 300 | Set-Content -LiteralPath $destination -Encoding UTF8
            }
        }
        Write-IRLog -Message ("Evidência salva: {0}" -f $destination) -Level SUCCESS
        return $destination
    }
    catch {
        Write-IRLog -Message ("Falha ao salvar {0}: {1}" -f $destination, $_.Exception.Message) -Level ERROR
        return $null
    }
}

<#
.FUNÇÃO: Add-IRFinding
.OBJETIVO: Adiciona um achado resumido à lista central da sessão.
.COMO FUNCIONA: Recebe módulo, categoria, descrição, nível de risco, evidência relativa e status. Cria um PSCustomObject com IncidentId e timestamp ISO 8601, adiciona-o à lista genérica Findings e retorna o objeto. Risk é limitado por ValidateSet. Um finding é um apontamento de triagem, não uma conclusão forense.
#>
function Add-IRFinding {
    param(
        [string]$Module,
        [string]$Category,
        [string]$Description,
        [ValidateSet('Informational','Low','Medium','High','Critical','Unknown')][string]$Risk = 'Informational',
        [string]$Evidence = '',
        [string]$Status = 'NeedsReview'
    )

    $finding = [PSCustomObject]@{
        IncidentId = $script:IR.IncidentId
        Timestamp  = (Get-Date).ToString('o')
        Module     = $Module
        Category   = $Category
        Description= $Description
        Risk       = $Risk
        Evidence   = $Evidence
        Status     = $Status
    }
    $script:IR.Findings.Add($finding)
    return $finding
}

<#
.FUNÇÃO: Show-IRTable
.OBJETIVO: Exibe uma coleção no terminal em formato de tabela.
.COMO FUNCIONA: Recebe Items e mensagem opcional para coleção vazia. Se não houver itens, mostra aviso; caso contrário usa Format-Table -AutoSize -Wrap e Out-Host. É uma função de apresentação: os dados originais devem ser preservados pelos módulos em JSON/CSV.
#>
function Show-IRTable {
    param([object[]]$Items, [string]$EmptyMessage = 'Nenhum resultado retornado.')
    if (!$Items -or $Items.Count -eq 0) {
        Write-Host $EmptyMessage -ForegroundColor Yellow
        return
    }
    $Items | Format-Table -AutoSize -Wrap | Out-Host
}

<#
.FUNÇÃO: Read-IRChoice
.OBJETIVO: Lê uma opção digitada pelo operador e remove espaços externos.
.COMO FUNCIONA: Recebe texto de prompt opcional, chama Read-Host e aplica Trim. Retorna string. A validação da opção acontece no switch do menu.
#>
function Read-IRChoice {
    param([string]$Prompt = 'Selecione uma opção')
    return (Read-Host $Prompt).Trim()
}

<#
.FUNÇÃO: Pause-IR
.OBJETIVO: Pausa a interface para permitir a leitura dos resultados.
.COMO FUNCIONA: Aguarda ENTER via Read-Host e descarta o texto retornado. Não altera o estado do incidente.
#>
function Pause-IR {
    [void](Read-Host 'Pressione ENTER para continuar')
}

# METADADOS E PREPARAÇÃO: valida ambiente, cria workspace e registra contexto inicial.
# ------------------------------ BASE: METADATA -----------------------------

<#
.FUNÇÃO: Initialize-IRToolkit
.OBJETIVO: Executa as verificações e prepara a sessão antes de abrir o menu.
.COMO FUNCIONA: Confirma Windows, detecta elevação, permite escolher diretório-base, cria workspace, registra versão/usuário/host/permissões em Metadata.json e coleta inventário inicial do endpoint. Retorna true se a inicialização principal funcionar e false se houver falha crítica. A escolha de pasta e a coleta inicial são interativas. O inventário é feito antes do menu para deixar contexto mínimo registrado.
#>
function Initialize-IRToolkit {
    if (!(Test-IRWindows)) {
        Write-Host 'Esta ferramenta foi projetada para execução no Windows.' -ForegroundColor Red
        return $false
    }

    $script:IR.IsAdmin = Test-IRAdministrator

    $defaultBase = Join-Path $env:ProgramData 'IR_Toolkit\Incidents'
    Write-Host 'Diretório padrão de incidentes:' -ForegroundColor Gray
    Write-Host ("  {0}" -f $defaultBase) -ForegroundColor Cyan
    $custom = Read-Host 'Deseja informar outro diretório? (S/N)'
    if ($custom -match '^(S|s)') {
        $chosen = Read-Host 'Informe o caminho completo'
        if (![string]::IsNullOrWhiteSpace($chosen)) { $defaultBase = $chosen }
    }

    if (!(New-IRIncidentWorkspace -BasePath $defaultBase)) { return $false }

    Write-IRLog -Message 'Inicialização da IR Toolkit.' -Level SUCCESS
    Write-IRLog -Message ("PowerShell: {0} ({1})" -f $PSVersionTable.PSVersion, $PSVersionTable.PSEdition)
    if ($script:IR.IsAdmin) {
        Write-IRLog -Message 'Sessão elevada: Administrador.' -Level SUCCESS
    }
    else {
        Write-IRLog -Message 'Sessão sem privilégios administrativos. Algumas coletas podem ser incompletas.' -Level WARN
    }

    $metadata = [PSCustomObject]@{
        ToolName          = $script:IR.Name
        ToolVersion       = $script:IR.Version
        Sprint            = $script:IR.Sprint
        IncidentId        = $script:IR.IncidentId
        StartedAt         = $script:IR.StartedAt.ToString('o')
        ComputerName      = $env:COMPUTERNAME
        CurrentUser       = [Security.Principal.WindowsIdentity]::GetCurrent().Name
        PowerShellVersion = $PSVersionTable.PSVersion.ToString()
        PSEdition         = $PSVersionTable.PSEdition
        IsAdministrator   = $script:IR.IsAdmin
        Workspace         = $script:IR.IncidentPath
    }
    Save-IRObject -InputObject $metadata -RelativePath 'Metadata.json' -Format json | Out-Null

    $system = Get-IRSystemInformation
    Save-IRObject -InputObject $system -RelativePath 'SystemInfo\SystemInfo.json' -Format json | Out-Null
    return $true
}

# MÓDULO DE SISTEMA: informações de identificação e configuração do endpoint.
# ------------------------------ MODULE: SYSTEM -----------------------------

<#
.FUNÇÃO: Invoke-IRSystemInfo
.OBJETIVO: Executa novamente a coleta de inventário básico do endpoint.
.COMO FUNCIONA: Chama Get-IRSystemInformation, grava SystemInfo\SystemInfo.json, mostra propriedades no terminal e registra finding informativo. É útil quando o operador deseja atualizar o contexto durante a sessão; cada execução pode refletir um estado diferente do endpoint.
#>
function Invoke-IRSystemInfo {
    Write-IRLog -Message 'Coletando informações do endpoint.'
    $result = Get-IRSystemInformation
    Save-IRObject -InputObject $result -RelativePath 'SystemInfo\SystemInfo.json' -Format json | Out-Null
    $result | Format-List | Out-Host
    Add-IRFinding -Module 'SystemInfo' -Category 'EndpointInventory' -Description 'Inventário básico do endpoint coletado.' -Risk Informational -Evidence 'SystemInfo\SystemInfo.json' -Status Collected | Out-Null
}

# MÓDULOS DE TRIAGEM: reaproveitam verificações do script de referência.
# Cada módulo coleta um tipo de artefato e grava o resultado sem alterar o endpoint.
# ------------------------------ MODULE: ORIGINAL CHECKS --------------------

<#
.FUNÇÃO: Invoke-IRRecentMsiInstallations
.OBJETIVO: Consulta eventos de instalação MSI no log Application.
.COMO FUNCIONA: Filtra evento 11707, limita a 20 eventos mais recentes e seleciona horário, ID, provedor e mensagem. Grava JSON, mostra tabela e registra quantidade. O evento indica instalações MSI registradas por esse provedor; não detecta todos os instaladores, métodos portáteis ou instalações silenciosas.
#>
function Invoke-IRRecentMsiInstallations {
    Write-IRLog -Message 'Consultando eventos de instalação MSI (evento 11707).'
    $items = @(Get-WinEvent -FilterHashtable @{LogName='Application'; Id=11707} -MaxEvents 20 -ErrorAction SilentlyContinue |
        Select-Object TimeCreated, Id, ProviderName, Message)
    Save-IRObject -InputObject $items -RelativePath 'Events\RecentMsiInstallations.json' -Format json | Out-Null
    Show-IRTable -Items $items -EmptyMessage 'Nenhum evento MSI 11707 encontrado ou log indisponível.'
    Add-IRFinding -Module 'EventLogs' -Category 'MsiInstallations' -Description ("Eventos MSI encontrados: {0}. Não representa todos os métodos de instalação." -f $items.Count) -Risk Informational -Evidence 'Events\RecentMsiInstallations.json' -Status Collected | Out-Null
}

<#
.FUNÇÃO: Invoke-IRRecentFiles
.OBJETIVO: Procura arquivos recentes de extensões selecionadas nos perfis do usuário.
.COMO FUNCIONA: Solicita janela em dias (padrão 2, limite 90), define extensões de interesse e percorre USERPROFILE, LOCALAPPDATA e APPDATA. Considera CreationTime ou LastWriteTime, captura metadados e trata erros por pasta para continuar a coleta. Grava JSON e registra finding. A busca recursiva pode ser demorada e gerar muitos resultados; timestamps podem ser alterados e não provam execução nem malícia.
#>
function Invoke-IRRecentFiles {
    $daysInput = Read-Host 'Janela de busca em dias (padrão 2)'
    $days = 2
    if ($daysInput -match '^\d+$' -and [int]$daysInput -gt 0 -and [int]$daysInput -le 90) { $days = [int]$daysInput }
    $since = (Get-Date).AddDays(-$days)
    $extensions = @('.exe','.msi','.html','.htm','.bat','.cmd','.ps1','.vbs','.js','.zip','.rar','.dll')
    $paths = @($env:USERPROFILE, $env:LOCALAPPDATA, $env:APPDATA) | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique
    Write-IRLog -Message ("Procurando arquivos com extensões selecionadas modificados/criados nos últimos {0} dias." -f $days) -Level INFO

    $items = @()
    foreach ($path in $paths) {
        try {
            $items += Get-ChildItem -LiteralPath $path -File -Recurse -Force -ErrorAction SilentlyContinue |
                Where-Object {
                    $_.Extension.ToLowerInvariant() -in $extensions -and
                    ($_.CreationTime -ge $since -or $_.LastWriteTime -ge $since)
                } |
                Select-Object FullName, Name, Extension, Length, CreationTime, LastWriteTime
        }
        catch {
            Write-IRLog -Message ("Erro parcial ao pesquisar {0}: {1}" -f $path, $_.Exception.Message) -Level WARN
        }
    }
    $items = @($items | Sort-Object FullName -Unique)
    Save-IRObject -InputObject $items -RelativePath 'Files\RecentFiles.json' -Format json | Out-Null
    Show-IRTable -Items $items -EmptyMessage 'Nenhum arquivo correspondente encontrado.'
    Add-IRFinding -Module 'FileAnalysis' -Category 'RecentFiles' -Description ("Arquivos correspondentes encontrados: {0}. Datas são pistas, não prova de execução." -f $items.Count) -Risk Informational -Evidence 'Files\RecentFiles.json' -Status NeedsReview | Out-Null
}

<#
.FUNÇÃO: Invoke-IRRecentShortcuts
.OBJETIVO: Coleta atalhos da pasta Recent do usuário atual.
.COMO FUNCIONA: Lista até 100 arquivos ordenados por LastWriteTime e grava nome, caminho, datas e tamanho. Um atalho pode indicar acesso recente a um item, mas não prova que o alvo foi executado; atalhos podem estar ausentes ou ser limpos.
#>
function Invoke-IRRecentShortcuts {
    $recentPath = Join-Path $env:APPDATA 'Microsoft\Windows\Recent'
    Write-IRLog -Message 'Consultando atalhos recentes do usuário.'
    $items = @()
    if (Test-Path -LiteralPath $recentPath) {
        $items = @(Get-ChildItem -LiteralPath $recentPath -File -Force -ErrorAction SilentlyContinue |
            Sort-Object LastWriteTime -Descending |
            Select-Object -First 100 Name, FullName, CreationTime, LastWriteTime, Length)
    }
    Save-IRObject -InputObject $items -RelativePath 'Files\RecentShortcuts.json' -Format json | Out-Null
    Show-IRTable -Items $items
    Add-IRFinding -Module 'FileAnalysis' -Category 'RecentShortcuts' -Description ("Atalhos recentes coletados: {0}. Não comprovam execução." -f $items.Count) -Risk Informational -Evidence 'Files\RecentShortcuts.json' -Status Collected | Out-Null
}

<#
.FUNÇÃO: Invoke-IRPrefetch
.OBJETIVO: Lista arquivos Prefetch modificados dentro de uma janela temporal.
.COMO FUNCIONA: Solicita dias (padrão 2, limite 90), consulta %SystemRoot%\Prefetch e lista arquivos .pf com metadados. Grava JSON e finding. Prefetch pode fornecer pistas de execução, mas LastWriteTime do .pf não é um histórico completo nem necessariamente a hora exata de execução. A disponibilidade depende da configuração e edição do Windows.
#>
function Invoke-IRPrefetch {
    $prefetchPath = Join-Path $env:SystemRoot 'Prefetch'
    $daysInput = Read-Host 'Janela de busca em dias (padrão 2)'
    $days = 2
    if ($daysInput -match '^\d+$' -and [int]$daysInput -gt 0 -and [int]$daysInput -le 90) { $days = [int]$daysInput }
    $since = (Get-Date).AddDays(-$days)
    Write-IRLog -Message 'Consultando arquivos Prefetch recentes.'
    $items = @()
    if (Test-Path -LiteralPath $prefetchPath) {
        $items = @(Get-ChildItem -LiteralPath $prefetchPath -Filter '*.pf' -File -Force -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTime -ge $since } |
            Sort-Object LastWriteTime -Descending |
            Select-Object Name, FullName, CreationTime, LastWriteTime, Length)
    }
    Save-IRObject -InputObject $items -RelativePath 'Processes\RecentPrefetch.json' -Format json | Out-Null
    Show-IRTable -Items $items
    Add-IRFinding -Module 'Processes' -Category 'Prefetch' -Description ("Arquivos Prefetch alterados na janela: {0}. Prefetch não é histórico completo de execução." -f $items.Count) -Risk Informational -Evidence 'Processes\RecentPrefetch.json' -Status NeedsReview | Out-Null
}

<#
.FUNÇÃO: Invoke-IRLocalUsers
.OBJETIVO: Inventaria contas locais para apoiar a identificação de contas inesperadas.
.COMO FUNCIONA: Tenta Get-LocalUser; se o cmdlet/módulo falhar, usa CIM Win32_UserAccount filtrando LocalAccount=True. Registra campos de conta, estado, SID e datas disponíveis. Grava JSON e finding. O fallback tem campos diferentes e não substitui a análise de grupos, logons ou contas de domínio.
#>
function Invoke-IRLocalUsers {
    Write-IRLog -Message 'Coletando contas locais.'
    $items = @()
    try {
        $items = @(Get-LocalUser -ErrorAction Stop | Select-Object Name, Enabled, SID, LastLogon, PasswordLastSet, PrincipalSource)
    }
    catch {
        Write-IRLog -Message ("Get-LocalUser indisponível ou falhou: {0}. Tentando CIM." -f $_.Exception.Message) -Level WARN
        try {
            $items = @(Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=True' -ErrorAction Stop |
                Select-Object Name, Disabled, Lockout, SID, Status, Domain)
        }
        catch {
            Write-IRLog -Message ("Não foi possível coletar contas locais: {0}" -f $_.Exception.Message) -Level ERROR
        }
    }
    Save-IRObject -InputObject $items -RelativePath 'SystemInfo\LocalUsers.json' -Format json | Out-Null
    Show-IRTable -Items $items
    Add-IRFinding -Module 'SystemInfo' -Category 'LocalAccounts' -Description ("Contas locais coletadas: {0}. Validar contas desconhecidas com o inventário corporativo." -f $items.Count) -Risk Informational -Evidence 'SystemInfo\LocalUsers.json' -Status NeedsReview | Out-Null
}

<#
.FUNÇÃO: Invoke-IRPowerShellEvents
.OBJETIVO: Coleta os eventos recentes do canal PowerShell Operational.
.COMO FUNCIONA: Usa Get-WinEvent no canal Microsoft-Windows-PowerShell/Operational, limita a 50 e seleciona campos principais. Grava JSON e registra quantidade. A existência e detalhamento dos eventos dependem da política de logging, retenção e permissões; ausência de eventos não prova ausência de PowerShell.
#>
function Invoke-IRPowerShellEvents {
    Write-IRLog -Message 'Consultando eventos recentes do PowerShell Operational.'
    $items = @(Get-WinEvent -LogName 'Microsoft-Windows-PowerShell/Operational' -MaxEvents 50 -ErrorAction SilentlyContinue |
        Select-Object TimeCreated, Id, LevelDisplayName, ProviderName, Message)
    Save-IRObject -InputObject $items -RelativePath 'Events\PowerShellOperational.json' -Format json | Out-Null
    Show-IRTable -Items $items -EmptyMessage 'Log indisponível, vazio ou sem permissão.'
    Add-IRFinding -Module 'EventLogs' -Category 'PowerShellOperational' -Description ("Eventos PowerShell coletados: {0}. A disponibilidade depende da configuração de logging." -f $items.Count) -Risk Informational -Evidence 'Events\PowerShellOperational.json' -Status Collected | Out-Null
}

<#
.FUNÇÃO: Invoke-IRPowerShellScriptBlockEvents
.OBJETIVO: Busca eventos 4104 associados ao Script Block Logging do PowerShell.
.COMO FUNCIONA: Filtra o canal operacional pelo ID 4104 e limita a 50 eventos. Grava horário, ID e mensagem em JSON. O evento pode conter conteúdo de blocos de script quando a política correspondente está habilitada. Não cobre toda execução possível e pode conter dados sensíveis ou segredos; proteja os arquivos.
#>
function Invoke-IRPowerShellScriptBlockEvents {
    Write-IRLog -Message 'Consultando eventos 4104 (Script Block Logging).'
    $items = @(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-PowerShell/Operational'; Id=4104} -MaxEvents 50 -ErrorAction SilentlyContinue |
        Select-Object TimeCreated, Id, Message)
    Save-IRObject -InputObject $items -RelativePath 'Events\PowerShellScriptBlocks.json' -Format json | Out-Null
    Show-IRTable -Items $items -EmptyMessage 'Nenhum evento 4104 encontrado. Isso não significa que scripts não foram executados.'
    Add-IRFinding -Module 'EventLogs' -Category 'ScriptBlockLogging' -Description ("Eventos 4104 coletados: {0}. Depende de Script Block Logging habilitado." -f $items.Count) -Risk Informational -Evidence 'Events\PowerShellScriptBlocks.json' -Status Collected | Out-Null
}

<#
.FUNÇÃO: Invoke-IRScheduledTasks
.OBJETIVO: Inventaria tarefas agendadas e suas ações configuradas.
.COMO FUNCIONA: Usa Get-ScheduledTask; para cada tarefa tenta obter LastRunTime, NextRunTime e LastTaskResult via Get-ScheduledTaskInfo. Registra nome, caminho, estado, autor, descrição e ações (executável/argumentos). Grava JSON e finding. É inventário, não atribuição automática de risco. Autor e descrição podem estar vazios ou falsificados; revisar caminhos, assinaturas, contexto e histórico do TaskScheduler.
#>
function Invoke-IRScheduledTasks {
    Write-IRLog -Message 'Coletando tarefas agendadas (inventário; sem inferir data de criação).'
    $items = @()
    try {
        $items = @(Get-ScheduledTask -ErrorAction Stop | ForEach-Object {
            $task = $_
            $info = $null
            try { $info = $task | Get-ScheduledTaskInfo -ErrorAction Stop } catch {}
            [PSCustomObject]@{
                TaskName       = $task.TaskName
                TaskPath       = $task.TaskPath
                State          = [string]$task.State
                Author         = $task.Author
                Description    = $task.Description
                # Nem toda ação é "executar programa": ações COM (ComHandler) não têm Execute/Arguments.
                # Get-IRPropValue evita erro do StrictMode e registra o ClassId nesses casos.
                Actions        = (@($task.Actions | ForEach-Object {
                    $exec = Get-IRPropValue -InputObject $_ -Name 'Execute'
                    if ($exec) { '{0} {1}' -f $exec, (Get-IRPropValue -InputObject $_ -Name 'Arguments') }
                    else { 'ComHandler ClassId={0} Data={1}' -f (Get-IRPropValue -InputObject $_ -Name 'ClassId'), (Get-IRPropValue -InputObject $_ -Name 'Data') }
                }) -join ' | ')
                LastRunTime    = if ($info) { $info.LastRunTime } else { $null }
                NextRunTime    = if ($info) { $info.NextRunTime } else { $null }
                LastTaskResult = if ($info) { $info.LastTaskResult } else { $null }
            }
        })
    }
    catch {
        Write-IRLog -Message ("Falha ao enumerar tarefas: {0}" -f $_.Exception.Message) -Level ERROR
    }
    Save-IRObject -InputObject $items -RelativePath 'Persistence\ScheduledTasks.json' -Format json | Out-Null
    Show-IRTable -Items $items
    Add-IRFinding -Module 'Persistence' -Category 'ScheduledTasks' -Description ("Tarefas inventariadas: {0}. Revisar ações, caminhos e contexto; não há data de criação confiável neste inventário." -f $items.Count) -Risk Informational -Evidence 'Persistence\ScheduledTasks.json' -Status NeedsReview | Out-Null
}

<#
.FUNÇÃO: Invoke-IRUnsignedRunningFiles
.OBJETIVO: Verifica o estado Authenticode dos executáveis associados a processos em execução.
.COMO FUNCIONA: Obtém caminhos únicos de Win32_Process, consulta Get-AuthenticodeSignature e mantém resultados cujo status não seja Valid ou cuja verificação falhe. Grava JSON e finding. NotSigned não significa malware; software interno e ferramentas legítimas podem não ser assinados. Valid também não garante comportamento benigno. O script examina apenas processos com caminho acessível.
#>
function Invoke-IRUnsignedRunningFiles {
    Write-IRLog -Message 'Verificando assinaturas dos executáveis associados a processos em execução.'
    $paths = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
        Where-Object { $_.ExecutablePath } |
        Select-Object -ExpandProperty ExecutablePath -Unique)
    $items = @()
    foreach ($path in $paths) {
        try {
            $signature = Get-AuthenticodeSignature -LiteralPath $path -ErrorAction Stop
            if ($signature.Status -ne 'Valid') {
                $items += [PSCustomObject]@{
                    Path          = $path
                    Signature     = [string]$signature.Status
                    SignerSubject = if ($signature.SignerCertificate) { $signature.SignerCertificate.Subject } else { $null }
                }
            }
        }
        catch {
            $items += [PSCustomObject]@{ Path = $path; Signature = 'CheckFailed'; SignerSubject = $null }
        }
    }
    Save-IRObject -InputObject $items -RelativePath 'Processes\NonValidSignatures.json' -Format json | Out-Null
    Show-IRTable -Items $items -EmptyMessage 'Nenhum executável com assinatura diferente de Valid foi retornado.'
    Add-IRFinding -Module 'Processes' -Category 'Authenticode' -Description ("Executáveis sem assinatura Valid ou cuja validação falhou: {0}. Isso não comprova malware." -f $items.Count) -Risk Informational -Evidence 'Processes\NonValidSignatures.json' -Status NeedsReview | Out-Null
}

<#
.FUNÇÃO: Invoke-IRRunningProcesses
.OBJETIVO: Gera inventário básico dos processos em execução.
.COMO FUNCIONA: Consulta Win32_Process via CIM e coleta nome, PID, PPID, caminho, linha de comando e data de criação. Tenta obter proprietário com GetOwner; falhas individuais são toleradas. Grava JSON, exibe resumo e registra finding. A linha de comando pode conter tokens, senhas ou outros dados sensíveis. Processos protegidos podem ocultar informações.
#>
function Invoke-IRRunningProcesses {
    Write-IRLog -Message 'Coletando processos em execução.'
    $items = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | ForEach-Object {
        $owner = $null
        try {
            $ownerResult = Invoke-CimMethod -InputObject $_ -MethodName GetOwner -ErrorAction Stop
            if ($ownerResult.ReturnValue -eq 0) { $owner = '{0}\{1}' -f $ownerResult.Domain, $ownerResult.User }
        } catch {}
        [PSCustomObject]@{
            ProcessName    = $_.Name
            ProcessId      = $_.ProcessId
            ParentProcessId= $_.ParentProcessId
            ExecutablePath = $_.ExecutablePath
            CommandLine    = $_.CommandLine
            Owner          = $owner
            CreationDate   = $_.CreationDate
        }
    })
    Save-IRObject -InputObject $items -RelativePath 'Processes\RunningProcesses.json' -Format json | Out-Null
    Show-IRTable -Items ($items | Select-Object ProcessName, ProcessId, ParentProcessId, Owner, ExecutablePath)
    Add-IRFinding -Module 'Processes' -Category 'ProcessInventory' -Description ("Processos inventariados: {0}." -f $items.Count) -Risk Informational -Evidence 'Processes\RunningProcesses.json' -Status Collected | Out-Null
}


# ------------------------------ SPRINT 2: PROCESS INVESTIGATION --------------

<#
.FUNÇÃO: Invoke-IRProcessAnalysis
.OBJETIVO: Enriquece o inventário de processos com contexto de pai, usuário, argumentos, hash e assinatura.
.COMO FUNCIONA: Faz uma única consulta Win32_Process, cria índice por PID, verifica padrões heurísticos na linha de comando, tenta obter owner, relaciona PPID ao processo pai e coleta metadados de arquivo, SHA-256 e Authenticode quando há caminho acessível. Produz JSON/CSV, mostra apenas os casos marcados Review e registra resumo. Indicadores são pistas, não vereditos; hash identifica conteúdo no momento da coleta; assinatura válida não garante benignidade. Não encerra processos nem altera arquivos.
#>
# SPRINT 2 — ANÁLISE CONTEXTUAL DE PROCESSOS
# Este módulo amplia o inventário básico da Sprint 1. Veja os comentários por etapa
# dentro da função para entender correlação de PID, heurísticas, hash e assinatura.
function Invoke-IRProcessAnalysis {
    <#
    .SYNOPSIS
        Realiza uma análise contextual dos processos em execução.
    .DESCRIPTION
        Esta função amplia o inventário simples da Sprint 1. Ela coleta
        informações do processo, relaciona cada processo ao seu processo pai,
        examina indicadores textuais na linha de comando e calcula hash/
        assinatura dos executáveis quando o caminho está disponível.

        IMPORTANTE:
        - Um indicador suspeito é apenas uma pista para investigação.
        - Hash, assinatura válida ou ausência de alertas não provam que um
          processo é seguro.
        - A função é somente de coleta: não encerra processos nem altera arquivos.
    #>

    Write-IRLog -Message 'Iniciando análise contextual dos processos (Sprint 2).'

    # ETAPA 1 — Coletar a lista de processos uma única vez.
    # Usamos Win32_Process via CIM porque essa classe fornece PID, PID pai,
    # caminho do executável, linha de comando e horário de criação.
    try {
        $rawProcesses = @(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop)
    }
    catch {
        Write-IRLog -Message ("Falha ao consultar Win32_Process: {0}" -f $_.Exception.Message) -Level ERROR
        return
    }

    # ETAPA 2 — Criar um índice por PID.
    # Isso permite localizar rapidamente o processo pai sem consultar o
    # Windows repetidamente para cada processo filho.
    $processById = @{}
    foreach ($process in $rawProcesses) {
        $processById[[string]$process.ProcessId] = $process
    }

    # ETAPA 3 — Definir padrões que merecem revisão na linha de comando.
    # São exemplos de argumentos/ferramentas frequentemente vistos em
    # investigações. Eles também aparecem em atividades administrativas
    # legítimas; portanto, não são uma lista de malware.
    $commandLinePatterns = @(
        'EncodedCommand',
        'FromBase64String',
        'DownloadString',
        'DownloadFile',
        'Invoke-Expression',
        'IEX\s*\(',
        ' -enc(?:\s|$)',
        ' -e(?:\s|$)',
        'WindowStyle\s+Hidden',
        'ExecutionPolicy\s+Bypass'
    )

    # ETAPA 4 — Montar um registro enriquecido para cada processo.
    $items = foreach ($process in $rawProcesses) {
        $owner = $null
        $parentName = $null
        $parentPath = $null
        $indicators = New-Object 'System.Collections.Generic.List[string]'

        # 4.1 — Descobrir o usuário proprietário do processo.
        # GetOwner é um método da classe Win32_Process. Em alguns processos,
        # o Windows pode negar a consulta; nesse caso, mantemos o campo vazio.
        try {
            $ownerResult = Invoke-CimMethod -InputObject $process -MethodName GetOwner -ErrorAction Stop
            if ($ownerResult.ReturnValue -eq 0) {
                $owner = '{0}\{1}' -f $ownerResult.Domain, $ownerResult.User
            }
        }
        catch {
            # Falha de permissão ou processo protegido: não interrompe a coleta.
        }

        # 4.2 — Relacionar o processo ao seu pai usando o índice de PID.
        # PPID significa Parent Process ID (identificador do processo pai).
        $parentKey = [string]$process.ParentProcessId
        if ($processById.ContainsKey($parentKey)) {
            $parentProcess = $processById[$parentKey]
            $parentName = $parentProcess.Name
            $parentPath = $parentProcess.ExecutablePath
        }
        else {
            # O pai pode já ter encerrado, especialmente em processos curtos.
            $parentName = 'Não localizado (pode ter encerrado)'
        }

        # 4.3 — Procurar indicadores na linha de comando.
        # A comparação é textual: encontrar um padrão não confirma execução
        # maliciosa. O analista deve conferir contexto, usuário, caminho e horário.
        $commandLine = [string]$process.CommandLine
        foreach ($pattern in $commandLinePatterns) {
            if ($commandLine -match $pattern) {
                if (!$indicators.Contains($pattern)) {
                    $indicators.Add($pattern)
                }
            }
        }

        # 4.4 — Obter metadados, hash SHA-256 e assinatura do executável.
        # O hash identifica o conteúdo exato do arquivo naquele momento.
        # A assinatura ajuda a verificar autoria/integridade, mas não garante
        # que o arquivo seja benigno. Arquivos sem caminho não são analisáveis aqui.
        $fileHash = $null
        $signatureStatus = 'Unavailable'
        $signerSubject = $null
        $fileCompany = $null
        $fileDescription = $null
        $fileVersion = $null
        $fileLastWriteTime = $null

        if (![string]::IsNullOrWhiteSpace([string]$process.ExecutablePath)) {
            try {
                $file = Get-Item -LiteralPath $process.ExecutablePath -ErrorAction Stop
                $fileLastWriteTime = $file.LastWriteTime
                $fileVersionInfo = $file.VersionInfo
                $fileCompany = $fileVersionInfo.CompanyName
                $fileDescription = $fileVersionInfo.FileDescription
                $fileVersion = $fileVersionInfo.FileVersion

                # Calcula SHA-256 do executável para permitir comparação futura
                # com outra coleta ou consulta em fonte de inteligência autorizada.
                $fileHash = (Get-FileHash -LiteralPath $process.ExecutablePath -Algorithm SHA256 -ErrorAction Stop).Hash

                # Get-AuthenticodeSignature retorna Valid, NotSigned, HashMismatch,
                # NotTrusted etc. O resultado deve ser interpretado com contexto.
                $signature = Get-AuthenticodeSignature -LiteralPath $process.ExecutablePath -ErrorAction Stop
                $signatureStatus = [string]$signature.Status
                if ($signature.SignerCertificate) {
                    $signerSubject = $signature.SignerCertificate.Subject
                }
            }
            catch {
                # Arquivo pode ter sido removido, estar bloqueado ou inacessível.
                # Registramos a limitação sem interromper a análise dos demais.
                if ($signatureStatus -eq 'Unavailable') {
                    $signatureStatus = 'CollectionError'
                }
            }
        }

        # 4.5 — Definir um nível de atenção inicial, não um veredito.
        # Os critérios são transparentes e simples para que o analista possa
        # revisar/ajustar. Não usamos "Malware" como classificação automática.
        $attention = 'Informational'
        if ($indicators.Count -gt 0) {
            $attention = 'Review'
        }
        if ($signatureStatus -in @('HashMismatch', 'NotTrusted', 'UnknownError')) {
            $attention = 'Review'
        }

        [PSCustomObject]@{
            ProcessName       = $process.Name
            ProcessId         = [uint32]$process.ProcessId
            ParentProcessId   = [uint32]$process.ParentProcessId
            ParentProcessName = $parentName
            ParentExecutable  = $parentPath
            Owner             = $owner
            CreationDate      = $process.CreationDate
            ExecutablePath    = $process.ExecutablePath
            CommandLine       = $commandLine
            CommandLineFlags  = @($indicators)
            Attention         = $attention
            SHA256            = $fileHash
            SignatureStatus   = $signatureStatus
            SignerSubject     = $signerSubject
            CompanyName       = $fileCompany
            FileDescription   = $fileDescription
            FileVersion       = $fileVersion
            FileLastWriteTime = $fileLastWriteTime
        }
    }

    # ETAPA 5 — Persistir a coleta em JSON.
    # JSON preserva melhor os campos e listas do que uma tabela no terminal.
    $relativePath = 'Processes\ProcessAnalysis.json'
    Save-IRObject -InputObject @($items) -RelativePath $relativePath -Format json | Out-Null

    # Também exportamos CSV para facilitar filtros e análise em ferramentas
    # como Excel. Campos que são listas podem aparecer serializados como texto.
    Save-IRObject -InputObject @($items) -RelativePath 'Processes\ProcessAnalysis.csv' -Format csv | Out-Null

    # ETAPA 6 — Mostrar primeiro os processos que merecem revisão.
    $reviewItems = @($items | Where-Object { $_.Attention -eq 'Review' })
    if ($reviewItems.Count -gt 0) {
        Write-Host ''
        Write-Host 'Processos com indicadores para revisão (não é confirmação de malware):' -ForegroundColor Yellow
        Show-IRTable -Items ($reviewItems | Select-Object ProcessName, ProcessId, ParentProcessName, Owner, Attention, SignatureStatus, CommandLine)
    }
    else {
        Write-Host 'Nenhum indicador simples foi encontrado. Isso não comprova que o endpoint esteja limpo.' -ForegroundColor Yellow
    }

    # ETAPA 7 — Registrar um resumo nos achados da sessão.
    # O arquivo completo contém os detalhes; o achado aponta para ele.
    Add-IRFinding -Module 'Processes' `
        -Category 'ContextualProcessAnalysis' `
        -Description ("Processos analisados: {0}; processos com indicadores para revisão: {1}. Indicadores são heurísticos e exigem validação." -f $items.Count, $reviewItems.Count) `
        -Risk Informational `
        -Evidence $relativePath `
        -Status NeedsReview | Out-Null

    Write-IRLog -Message ("Análise de processos concluída. Total: {0}; para revisão: {1}." -f $items.Count, $reviewItems.Count) -Level SUCCESS
}

# ACHADOS E RELATÓRIOS: resumo da sessão e exportação para análise posterior.
# ------------------------------ MODULE: FINDINGS / REPORT -------------------

<#
.FUNÇÃO: Show-IRFindings
.OBJETIVO: Mostra e salva os achados acumulados na sessão.
.COMO FUNCIONA: Se a lista estiver vazia, informa ao operador e retorna. Caso contrário ordena por timestamp, exibe tabela e grava Evidence\Findings.json. O arquivo contém resumos e referências; os dados completos permanecem nos artefatos de cada módulo.
#>
function Show-IRFindings {
    if ($script:IR.Findings.Count -eq 0) {
        Write-Host 'Nenhum achado foi registrado nesta sessão.' -ForegroundColor Yellow
        return
    }
    $script:IR.Findings | Sort-Object Timestamp | Format-Table Timestamp, Module, Category, Risk, Status, Description -AutoSize -Wrap | Out-Host
    Save-IRObject -InputObject @($script:IR.Findings) -RelativePath 'Evidence\Findings.json' -Format json | Out-Null
}

<#
.FUNÇÃO: Export-IRSessionReport
.OBJETIVO: Gera relatório consolidado em JSON e HTML.
.COMO FUNCIONA: Salva Findings.json, monta objeto com metadados da sessão, quantidade e lista de findings, e exporta IncidentReport.json. Depois codifica valores dinâmicos com HtmlEncode antes de montar linhas HTML, reduzindo risco de injeção no relatório. Salva IncidentReport.html e registra conclusão. Relatório resume achados; não substitui os arquivos brutos nem valida a interpretação do analista.
#>
function Export-IRSessionReport {
    $findingsPath = 'Evidence\Findings.json'
    Save-IRObject -InputObject @($script:IR.Findings) -RelativePath $findingsPath -Format json | Out-Null

    $report = [PSCustomObject]@{
        Tool            = $script:IR.Name
        Version         = $script:IR.Version
        IncidentId      = $script:IR.IncidentId
        ComputerName    = $env:COMPUTERNAME
        StartedAt       = $script:IR.StartedAt.ToString('o')
        ReportedAt      = (Get-Date).ToString('o')
        IsAdministrator = $script:IR.IsAdmin
        FindingsCount   = $script:IR.Findings.Count
        Findings        = @($script:IR.Findings)
        # ScopeNote é montado a partir da versão/sprint atuais para não ficar desatualizado
        # a cada nova entrega (antes estava fixo como "Sprint 2 report").
        ScopeNote       = ('IR Toolkit {0} (Sprints 1-{1}): results are triage leads, not a definitive malware verdict. Indicators are heuristic; collection coverage depends on OS configuration, audit policy, retention and privileges.' -f $script:IR.Version, $script:IR.Sprint)
    }
    Save-IRObject -InputObject $report -RelativePath 'Reports\IncidentReport.json' -Format json | Out-Null

    $htmlRows = foreach ($finding in $script:IR.Findings) {
        '<tr><td>{0}</td><td>{1}</td><td>{2}</td><td>{3}</td><td>{4}</td></tr>' -f
            [System.Net.WebUtility]::HtmlEncode([string]$finding.Timestamp),
            [System.Net.WebUtility]::HtmlEncode([string]$finding.Module),
            [System.Net.WebUtility]::HtmlEncode([string]$finding.Category),
            [System.Net.WebUtility]::HtmlEncode([string]$finding.Risk),
            [System.Net.WebUtility]::HtmlEncode([string]$finding.Description)
    }

    $html = @"
<!doctype html>
<html lang="pt-br">
<head>
<meta charset="utf-8">
<title>IR Toolkit - $($script:IR.IncidentId)</title>
<style>
body{font-family:Segoe UI,Arial,sans-serif;margin:32px;color:#20252b}
h1{color:#123b52}table{border-collapse:collapse;width:100%}
th,td{border:1px solid #d5dbe0;padding:8px;text-align:left;vertical-align:top}
th{background:#eaf0f4}.meta{background:#f5f7f8;padding:14px;margin:16px 0}
small{color:#5d6870}
</style>
</head>
<body>
<h1>IR Toolkit - Relatório de triagem</h1>
<div class="meta">
<b>Incidente:</b> $($script:IR.IncidentId)<br>
<b>Endpoint:</b> $($env:COMPUTERNAME)<br>
<b>Início:</b> $($script:IR.StartedAt)<br>
<b>Relatório:</b> $(Get-Date)<br>
<b>Achados registrados:</b> $($script:IR.Findings.Count)
</div>
<p>Este relatório consolida os achados coletados pela IR Toolkit. Classificações são apoio à triagem e exigem validação do analista. Ausência de achados não comprova ausência de comprometimento.</p>
<table><thead><tr><th>Data/hora</th><th>Módulo</th><th>Categoria</th><th>Risco</th><th>Descrição</th></tr></thead>
<tbody>
$($htmlRows -join "`n")
</tbody></table>
<p><small>IR Toolkit $($script:IR.Version) - Sprint $($script:IR.Sprint)</small></p>
</body></html>
"@
    $htmlPath = Join-Path $script:IR.IncidentPath 'Reports\IncidentReport.html'
    Set-Content -LiteralPath $htmlPath -Value $html -Encoding UTF8
    Write-IRLog -Message ("Relatórios exportados: {0}" -f $script:IR.IncidentPath) -Level SUCCESS
}


<#
.MÓDULO: SPRINT 3 — INVESTIGAÇÃO DE REDE
Este bloco acrescenta coletas de rede ao toolkit sem bloquear conexões nem
alterar a configuração do endpoint. Os dados são snapshots do momento da coleta.
#>

<#
.FUNÇÃO: Get-IRIPAddressScope
.OBJETIVO: Classificar um endereço IP em categorias técnicas gerais.
COMO FUNCIONA: Tenta converter a string em IPAddress e testa loopback,
link-local, multicast, faixas privadas IPv4 e ULA IPv6. Não consulta reputação,
geolocalização ou inteligência de ameaças. "Public" significa apenas que o endereço
não se enquadrou nas faixas locais/especiais avaliadas.
#>
function Get-IRIPAddressScope {
    param([string]$Address)

    if ([string]::IsNullOrWhiteSpace($Address)) { return 'Unknown/Empty' }
    try {
        $ip = [System.Net.IPAddress]::Parse($Address)
    } catch {
        return 'Invalid'
    }

    # IsLoopback é método ESTÁTICO de IPAddress (não propriedade da instância).
    if ([System.Net.IPAddress]::IsLoopback($ip)) { return 'Loopback' }
    if ($ip.Equals([System.Net.IPAddress]::Any) -or
        $ip.Equals([System.Net.IPAddress]::IPv6Any)) { return 'Unspecified' }
    # IPv6 link-local (fe80::/10): válido apenas no enlace local, não roteável.
    if ($ip.IsIPv6LinkLocal) { return 'LinkLocal' }
    if ($ip.IsIPv6Multicast) { return 'Multicast' }

    # Endereço IPv4 representado em IPv6 (ex.: ::ffff:192.168.0.10).
    # Convertemos para IPv4 para que as faixas privadas abaixo sejam avaliadas
    # corretamente, em vez de o endereço cair indevidamente em 'Public'.
    if ($ip.IsIPv4MappedToIPv6) { $ip = $ip.MapToIPv4() }

    if ($ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
        $b = $ip.GetAddressBytes()
        # IPv4 multicast usa 224.0.0.0/4 (primeiro octeto entre 224 e 239).
        if ($b[0] -ge 224 -and $b[0] -le 239) { return 'Multicast' }
        if ($b[0] -eq 10) { return 'Private' }
        if ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) { return 'Private' }
        if ($b[0] -eq 192 -and $b[1] -eq 168) { return 'Private' }
        if ($b[0] -eq 169 -and $b[1] -eq 254) { return 'LinkLocal' }
    }
    elseif ($ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
        $b = $ip.GetAddressBytes()
        # fc00::/7 é a faixa IPv6 Unique Local Address (ULA).
        if (($b[0] -band 0xFE) -eq 0xFC) { return 'Private/ULA' }
    }
    return 'Public'
}

<#
.FUNÇÃO: Get-IRNetworkProcessMap
.OBJETIVO: Criar contexto de processo para os PIDs vistos nas coletas de rede.
COMO FUNCIONA: Consulta Win32_Process uma vez, filtra os PIDs relevantes e tenta
obter o proprietário (GetOwner) para cada processo. O resultado é uma tabela
associativa PID->contexto. Processos que terminam durante a coleta podem não aparecer.
#>
function Get-IRNetworkProcessMap {
    param([int[]]$ProcessIds)

    $map = @{}
    $wanted = @($ProcessIds | Where-Object { $_ -gt 0 } | Select-Object -Unique)
    if ($wanted.Count -eq 0) { return $map }

    try {
        $all = @(Get-CimInstance -ClassName Win32_Process -ErrorAction Stop)
    } catch {
        Write-IRLog -Message ("Não foi possível consultar processos via CIM: {0}" -f $_.Exception.Message) -Level WARN
        return $map
    }

    foreach ($p in $all) {
        if ($wanted -notcontains [int]$p.ProcessId) { continue }
        $ownerName = $null
        try {
            $owner = Invoke-CimMethod -InputObject $p -MethodName GetOwner -ErrorAction Stop
            if ($owner.ReturnValue -eq 0) {
                if ($owner.Domain) { $ownerName = '{0}\{1}' -f $owner.Domain, $owner.User }
                else { $ownerName = $owner.User }
            }
        } catch {
            # A ausência de proprietário pode ser causada por ACL ou processo transitório.
        }
        $map[[int]$p.ProcessId] = [PSCustomObject]@{
            PID             = [int]$p.ProcessId
            ProcessName     = $p.Name
            ParentPID       = [int]$p.ParentProcessId
            ExecutablePath  = $p.ExecutablePath
            CommandLine     = $p.CommandLine
            Owner           = $ownerName
            CreationDate    = $p.CreationDate
        }
    }
    return $map
}

<#
.FUNÇÃO: Get-IRNetworkProcessContext
.OBJETIVO: Resolver o contexto de um PID coletado na rede.
.COMO FUNCIONA: Busca o PID na tabela gerada pelo helper de contexto. Se o processo
não estiver mais presente ou não puder ser consultado, devolve um objeto explícito
com o PID e status de resolução, sem interromper o módulo.
#>
function Get-IRNetworkProcessContext {
    param([int]$PIDValue, [hashtable]$ProcessMap)

    if ($ProcessMap.ContainsKey($PIDValue)) { return $ProcessMap[$PIDValue] }
    return [PSCustomObject]@{
        PID            = $PIDValue
        ProcessName    = $null
        ParentPID      = $null
        ExecutablePath = $null
        CommandLine    = $null
        Owner          = $null
        CreationDate   = $null
        Resolution     = 'Process not resolved (exited, protected, or unavailable)'
    }
}

<#
.FUNÇÃO: Invoke-IRTCPConnections
.OBJETIVO: Coletar conexões TCP e listeners, associando contexto do processo.
.COMO FUNCIONA: Get-NetTCPConnection retorna um snapshot com endereços, portas,
estado e PID. O toolkit enriquece os PIDs com nome, pai, caminho, comando, usuário
e data de criação. Listeners são exportados separadamente para facilitar revisão.
#>
function Invoke-IRTCPConnections {
    Write-IRLog -Message 'Coletando conexões TCP e portas em escuta...' -Level INFO
    try {
        $tcp = @(Get-NetTCPConnection -ErrorAction Stop)
    } catch {
        Write-IRLog -Message ("Falha na coleta TCP: {0}" -f $_.Exception.Message) -Level ERROR
        return
    }

    $processMap = Get-IRNetworkProcessMap -ProcessIds @($tcp | ForEach-Object { [int]$_.OwningProcess })
    $rows = @()
    foreach ($c in $tcp) {
        $ctx = Get-IRNetworkProcessContext -PIDValue ([int]$c.OwningProcess) -ProcessMap $processMap
        $remoteScope = Get-IRIPAddressScope -Address ([string]$c.RemoteAddress)
        $rows += [PSCustomObject]@{
            CollectedAt    = (Get-Date).ToString('o')
            LocalAddress  = $c.LocalAddress
            LocalPort    = [int]$c.LocalPort
            RemoteAddress = $c.RemoteAddress
            RemotePort   = [int]$c.RemotePort
            RemoteScope  = $remoteScope
            State        = [string]$c.State
            PID          = [int]$c.OwningProcess
            ProcessName  = $ctx.ProcessName
            ParentPID    = $ctx.ParentPID
            Owner        = $ctx.Owner
            ExecutablePath = $ctx.ExecutablePath
            CommandLine  = $ctx.CommandLine
            ProcessCreationDate = $ctx.CreationDate
        }
    }

    $listeners = @($rows | Where-Object { $_.State -eq 'Listen' })
    Save-IRObject -InputObject $rows -RelativePath 'Network\TCPConnections.json' -Format json | Out-Null
    Save-IRObject -InputObject $rows -RelativePath 'Network\TCPConnections.csv' -Format csv | Out-Null
    Save-IRObject -InputObject $listeners -RelativePath 'Network\TCPListeners.json' -Format json | Out-Null
    Write-IRLog -Message ("TCP coletado: {0} conexões/estados; {1} listeners." -f $rows.Count, $listeners.Count) -Level SUCCESS
    Show-IRTable -Items @($rows | Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,RemoteScope,State,PID,ProcessName) -EmptyMessage 'Nenhuma conexão TCP retornada.'
    Add-IRFinding -Module 'Network' -Category 'TCPConnections' -Description ("Snapshot TCP coletado: {0} registros, incluindo {1} listeners. IP público não significa atividade maliciosa." -f $rows.Count, $listeners.Count) -Risk Informational -Evidence 'Network\TCPConnections.json' -Status Collected | Out-Null
}

<#
.FUNÇÃO: Invoke-IRUDPEndpoints
.OBJETIVO: Coletar endpoints UDP locais e associar PID/contexto do processo.
.COMO FUNCIONA: Get-NetUDPEndpoint apresenta endereço e porta local, além do PID.
Como UDP não mantém conexão, esta coleta não apresenta peer remoto como uma conexão
TCP. Os dados são exportados em JSON e CSV para facilitar revisão.
#>
function Invoke-IRUDPEndpoints {
    Write-IRLog -Message 'Coletando endpoints UDP locais...' -Level INFO
    try {
        $udp = @(Get-NetUDPEndpoint -ErrorAction Stop)
    } catch {
        Write-IRLog -Message ("Falha na coleta UDP: {0}" -f $_.Exception.Message) -Level ERROR
        return
    }
    $processMap = Get-IRNetworkProcessMap -ProcessIds @($udp | ForEach-Object { [int]$_.OwningProcess })
    $rows = @()
    foreach ($e in $udp) {
        $ctx = Get-IRNetworkProcessContext -PIDValue ([int]$e.OwningProcess) -ProcessMap $processMap
        $rows += [PSCustomObject]@{
            CollectedAt   = (Get-Date).ToString('o')
            LocalAddress = $e.LocalAddress
            LocalPort   = [int]$e.LocalPort
            PID         = [int]$e.OwningProcess
            ProcessName = $ctx.ProcessName
            ParentPID   = $ctx.ParentPID
            Owner       = $ctx.Owner
            ExecutablePath = $ctx.ExecutablePath
            CommandLine = $ctx.CommandLine
            ProcessCreationDate = $ctx.CreationDate
        }
    }
    Save-IRObject -InputObject $rows -RelativePath 'Network\UDPEndpoints.json' -Format json | Out-Null
    Save-IRObject -InputObject $rows -RelativePath 'Network\UDPEndpoints.csv' -Format csv | Out-Null
    Write-IRLog -Message ("Endpoints UDP coletados: {0}" -f $rows.Count) -Level SUCCESS
    Show-IRTable -Items $rows -EmptyMessage 'Nenhum endpoint UDP retornado.'
    Add-IRFinding -Module 'Network' -Category 'UDPEndpoints' -Description ("Snapshot UDP coletado: {0} endpoints locais. UDP não permite inferir peer remoto nesta coleta." -f $rows.Count) -Risk Informational -Evidence 'Network\UDPEndpoints.json' -Status Collected | Out-Null
}

<#
.FUNÇÃO: Invoke-IRIPConfiguration
.OBJETIVO: Registrar configurações de interfaces de rede disponíveis.
.COMO FUNCIONA: Get-NetIPConfiguration fornece interface, endereços, gateways e
servidores DNS. A saída é convertida em objetos simples, evitando exportar objetos
complexos de cmdlets para o relatório.
#>
function Invoke-IRIPConfiguration {
    Write-IRLog -Message 'Coletando configuração IP das interfaces...' -Level INFO
    try {
        $configs = @(Get-NetIPConfiguration -ErrorAction Stop)
        $rows = foreach ($cfg in $configs) {
            [PSCustomObject]@{
                CollectedAt      = (Get-Date).ToString('o')
                InterfaceAlias    = $cfg.InterfaceAlias
                InterfaceIndex   = $cfg.InterfaceIndex
                InterfaceDescription = $cfg.InterfaceDescription
                IPv4Addresses   = (@($cfg.IPv4Address | ForEach-Object { $_.IPAddress }) -join '; ')
                IPv6Addresses   = (@($cfg.IPv6Address | ForEach-Object { $_.IPAddress }) -join '; ')
                IPv4DefaultGateway = (@($cfg.IPv4DefaultGateway | ForEach-Object { $_.NextHop }) -join '; ')
                IPv6DefaultGateway = (@($cfg.IPv6DefaultGateway | ForEach-Object { $_.NextHop }) -join '; ')
                DNSServers      = (@($cfg.DNSServer | ForEach-Object { $_.ServerAddresses }) -join '; ')
            }
        }
    } catch {
        Write-IRLog -Message ("Falha na coleta IP: {0}" -f $_.Exception.Message) -Level ERROR
        return
    }
    Save-IRObject -InputObject @($rows) -RelativePath 'Network\IPConfiguration.json' -Format json | Out-Null
    Write-IRLog -Message ("Interfaces/configurações coletadas: {0}" -f @($rows).Count) -Level SUCCESS
    Show-IRTable -Items @($rows) -EmptyMessage 'Nenhuma configuração de interface retornada.'
    Add-IRFinding -Module 'Network' -Category 'IPConfiguration' -Description ("Configuração IP coletada: {0} interfaces. Endereços e DNS refletem o estado no momento da coleta." -f @($rows).Count) -Risk Informational -Evidence 'Network\IPConfiguration.json' -Status Collected | Out-Null
}

<#
.FUNÇÃO: Invoke-IRDNSCache
.OBJETIVO: Coletar entradas disponíveis no cache do cliente DNS.
.COMO FUNCIONA: Get-DnsClientCache lê entradas em cache no endpoint e exporta
nome, tipo, dados, status, TTL e seção quando disponíveis. A cache é transitória,
não é histórico completo, e pode não conter consultas feitas por DoH, proxy ou cache
próprio da aplicação. As entradas não são atribuídas a processos nesta coleta.
#>
function Invoke-IRDNSCache {
    Write-IRLog -Message 'Coletando cache DNS do cliente...' -Level INFO
    try {
        $cache = @(Get-DnsClientCache -ErrorAction Stop)
        $rows = foreach ($entry in $cache) {
            [PSCustomObject]@{
                CollectedAt = (Get-Date).ToString('o')
                Entry       = $entry.Entry
                Name        = $entry.Name
                Type        = $entry.Type
                Data        = $entry.Data
                Status      = $entry.Status
                TimeToLive  = $entry.TimeToLive
                Section     = $entry.Section
            }
        }
    } catch {
        Write-IRLog -Message ("Falha na coleta DNS cache: {0}" -f $_.Exception.Message) -Level ERROR
        return
    }
    Save-IRObject -InputObject @($rows) -RelativePath 'Network\DNSClientCache.json' -Format json | Out-Null
    Save-IRObject -InputObject @($rows) -RelativePath 'Network\DNSClientCache.csv' -Format csv | Out-Null
    Write-IRLog -Message ("Entradas DNS cache coletadas: {0}" -f @($rows).Count) -Level SUCCESS
    Show-IRTable -Items @($rows) -EmptyMessage 'Cache DNS vazio ou sem entradas retornadas.'
    Add-IRFinding -Module 'Network' -Category 'DNSCache' -Description ("Entradas no cache DNS coletadas: {0}. Cache não representa histórico completo de resolução." -f @($rows).Count) -Risk Informational -Evidence 'Network\DNSClientCache.json' -Status Collected | Out-Null
}

<#
.FUNÇÃO: Invoke-IRNetworkInvestigation
.OBJETIVO: Orquestrar a investigação de rede da Sprint 3.
.COMO FUNCIONA: Explica o escopo e limitações, solicita confirmação, executa TCP,
UDP, IP e cache DNS em sequência. Cada módulo trata seus erros separadamente; uma
falha parcial não deveria impedir as demais coletas. Não realiza captura de pacotes,
bloqueio, alteração de firewall, encerramento de processos ou mudanças de configuração.
#>
function Invoke-IRNetworkInvestigation {
    Write-Host ''
    Write-Host 'SPRINT 3 — INVESTIGAÇÃO DE REDE' -ForegroundColor Cyan
    Write-Host 'Esta coleta é um snapshot local: TCP, UDP, configuração IP e cache DNS.' -ForegroundColor Gray
    Write-Host 'Não captura pacotes nem altera firewall, interfaces ou conexões.' -ForegroundColor Gray
    Write-Host 'A associação de PID pode falhar se o processo encerrar ou estiver protegido.' -ForegroundColor Yellow
    $confirm = Read-Host 'Deseja executar as coletas de rede? (S/N)'
    if ($confirm -notmatch '^(S|s)') {
        Write-IRLog -Message 'Investigação de rede cancelada pelo operador.'
        return
    }

    Invoke-IRTCPConnections
    Invoke-IRUDPEndpoints
    Invoke-IRIPConfiguration
    Invoke-IRDNSCache
    Write-IRLog -Message 'Investigação de rede Sprint 3 concluída.' -Level SUCCESS
}



<#
===============================================================================
SPRINT 4 — INVESTIGAÇÃO DE PERSISTÊNCIA E INICIALIZAÇÃO
===============================================================================
Objetivo: inventariar mecanismos de inicialização/persistência comuns do Windows:
serviços, tarefas agendadas, Run/RunOnce, pastas Startup e assinaturas WMI.

Esta sprint é somente coleta e triagem:
- Não desabilita serviços ou tarefas.
- Não remove chaves de Registro ou arquivos.
- Não altera assinaturas WMI.
- Não executa comandos encontrados.
- Um achado não é automaticamente malicioso; requer validação contextual.
Cada módulo é separado e trata falhas individualmente para permitir coleta parcial.
#>

<#
.FUNÇÃO: Get-IRPersistencePathAssessment
.OBJETIVO: Adicionar observações heurísticas simples a caminhos/comandos coletados.
COMO FUNCIONA: Procura referências a pastas de perfil/temporárias, hosts de script
e alguns padrões de argumentos que merecem revisão. Não interpreta a linha de comando
completamente nem confirma ameaça. É uma pista de triagem, com falso positivo.
#>
function Get-IRPersistencePathAssessment {
    param([string]$CommandLine)
    if ([string]::IsNullOrWhiteSpace($CommandLine)) { return 'Command/path not available' }
    $observations = New-Object System.Collections.Generic.List[string]
    if ($CommandLine -match '(?i)\\AppData\\(Local|Roaming)\\|\\Temp\\|\\Downloads\\') {
        $observations.Add('References user/temp/download location')
    }
    if ($CommandLine -match '(?i)\\powershell(\.exe)?\s|\\pwsh(\.exe)?\s|wscript\.exe|cscript\.exe|mshta\.exe|rundll32\.exe|regsvr32\.exe') {
        $observations.Add('Script host/system utility pattern; review context')
    }
    if ($CommandLine -match '(?i)-enc(odedcommand)?\s|frombase64string|downloadstring|invoke-expression|\biex\b') {
        $observations.Add('Command-line pattern often worth reviewing')
    }
    if ($observations.Count -eq 0) { return 'No simple heuristic matched (not a clean verdict)' }
    return ($observations -join '; ')
}

<#
.FUNÇÃO: Invoke-IRServicesPersistence
.OBJETIVO: Inventariar serviços Windows, com destaque para os configurados como Auto.
COMO FUNCIONA: Consulta Win32_Service via CIM, transforma os campos principais em
objetos simples, exporta JSON/CSV e registra um finding informativo.
LIMITES: O caminho do serviço pode conter argumentos; esta heurística não faz parsing
completo. Serviços legítimos podem ter caminhos/estados incomuns.
#>
function Invoke-IRServicesPersistence {
    Write-IRLog -Message 'Inventariando serviços do Windows...' -Level INFO
    try { $services = @(Get-CimInstance -ClassName Win32_Service -ErrorAction Stop) }
    catch {
        Write-IRLog -Message ("Falha ao coletar serviços: {0}" -f $_.Exception.Message) -Level ERROR
        return
    }
    $stamp = (Get-Date).ToString('o')
    $rows = foreach ($svc in $services) {
        [PSCustomObject]@{
            CollectedAt = $stamp
            Name = $svc.Name
            DisplayName = $svc.DisplayName
            State = $svc.State
            StartMode = $svc.StartMode
            StartName = $svc.StartName
            ProcessId = $svc.ProcessId
            ServiceType = $svc.ServiceType
            PathName = $svc.PathName
            Description = $svc.Description
            PathHeuristic = Get-IRPersistencePathAssessment -CommandLine ([string]$svc.PathName)
        }
    }
    $auto = @($rows | Where-Object { $_.StartMode -eq 'Auto' })
    Save-IRObject -InputObject @($rows) -RelativePath 'Persistence\Services.json' -Format json | Out-Null
    Save-IRObject -InputObject @($rows) -RelativePath 'Persistence\Services.csv' -Format csv | Out-Null
    Save-IRObject -InputObject @($auto) -RelativePath 'Persistence\AutoStartServices.json' -Format json | Out-Null
    Write-IRLog -Message ("Serviços coletados: {0}; modo automático: {1}" -f @($rows).Count, $auto.Count) -Level SUCCESS
    Show-IRTable -Items @($rows | Select-Object Name,DisplayName,State,StartMode,StartName,ProcessId,PathName) -EmptyMessage 'Nenhum serviço retornado.'
    Add-IRFinding -Module 'Persistence' -Category 'Services' -Description ("Inventário de serviços: {0}; modo Auto: {1}. O modo Auto sozinho não indica ameaça." -f @($rows).Count, $auto.Count) -Risk Informational -Evidence 'Persistence\Services.json' -Status Collected | Out-Null
}

<#
.FUNÇÃO: Invoke-IRScheduledTaskPersistence
.OBJETIVO: Coletar detalhes de tarefas agendadas, ampliando a coleta inicial da Sprint 1.
COMO FUNCIONA: Get-ScheduledTask enumera tarefas; ações, argumentos, working
directory, triggers, autor, principal, estado e caminho são convertidos em texto
para exportação. O comando encontrado é apenas registrado, nunca executado.
LIMITES: Propriedades de triggers variam e podem ser nulas; tarefas protegidas
podem restringir a visibilidade.
#>
function Invoke-IRScheduledTaskPersistence {
    Write-IRLog -Message 'Coletando detalhes de tarefas agendadas...' -Level INFO
    try { $tasks = @(Get-ScheduledTask -ErrorAction Stop) }
    catch {
        Write-IRLog -Message ("Falha ao enumerar tarefas: {0}" -f $_.Exception.Message) -Level ERROR
        return
    }
    $rows = foreach ($task in $tasks) {
        $actionsText = @($task.Actions | ForEach-Object {
            # Ações COM (ComHandler) não têm Execute/Arguments/WorkingDirectory: lidas com Get-IRPropValue.
            $exec = Get-IRPropValue -InputObject $_ -Name 'Execute'
            if ($exec) {
                ('Execute={0}; Arguments={1}; WorkingDirectory={2}' -f $exec, (Get-IRPropValue -InputObject $_ -Name 'Arguments'), (Get-IRPropValue -InputObject $_ -Name 'WorkingDirectory'))
            }
            else {
                ('ComHandler ClassId={0}; Data={1}' -f (Get-IRPropValue -InputObject $_ -Name 'ClassId'), (Get-IRPropValue -InputObject $_ -Name 'Data'))
            }
        }) -join ' || '
        # Tarefas sem gatilho têm Triggers nulo; @($null) geraria um item nulo no pipeline.
        # Where-Object { $_ } descarta esse item antes da leitura das propriedades.
        $triggersText = @($task.Triggers | Where-Object { $_ } | ForEach-Object {
            # Tipos de gatilho têm propriedades diferentes e Repetition pode ser nulo: leitura tolerante.
            $repetition = Get-IRPropValue -InputObject $_ -Name 'Repetition'
            # CimClass pode não existir em alguns gatilhos: usamos o nome do tipo do objeto como alternativa.
            $cimClass = Get-IRPropValue -InputObject $_ -Name 'CimClass'
            $triggerType = if ($cimClass) { $cimClass.CimClassName } else { $_.GetType().Name }
            ('Type={0}; StartBoundary={1}; Enabled={2}; RepetitionInterval={3}' -f $triggerType, (Get-IRPropValue -InputObject $_ -Name 'StartBoundary'), (Get-IRPropValue -InputObject $_ -Name 'Enabled'), (Get-IRPropValue -InputObject $repetition -Name 'Interval'))
        }) -join ' || '
        [PSCustomObject]@{
            CollectedAt = (Get-Date).ToString('o')
            TaskName = $task.TaskName
            TaskPath = $task.TaskPath
            State = [string]$task.State
            Author = $task.Author
            Description = $task.Description
            PrincipalUser = $task.Principal.UserId
            PrincipalLogon = $task.Principal.LogonType
            PrincipalRunLevel = $task.Principal.RunLevel
            Actions = $actionsText
            Triggers = $triggersText
            ActionHeuristic = Get-IRPersistencePathAssessment -CommandLine $actionsText
        }
    }
    Save-IRObject -InputObject @($rows) -RelativePath 'Persistence\ScheduledTasksDetailed.json' -Format json | Out-Null
    Save-IRObject -InputObject @($rows) -RelativePath 'Persistence\ScheduledTasksDetailed.csv' -Format csv | Out-Null
    Write-IRLog -Message ("Tarefas agendadas detalhadas: {0}" -f @($rows).Count) -Level SUCCESS
    Show-IRTable -Items @($rows | Select-Object TaskName,TaskPath,State,PrincipalUser,Actions) -EmptyMessage 'Nenhuma tarefa agendada retornada.'
    Add-IRFinding -Module 'Persistence' -Category 'ScheduledTasksDetailed' -Description ("Tarefas detalhadas coletadas: {0}. Compare ações, triggers, autor e caminhos com baseline." -f @($rows).Count) -Risk Informational -Evidence 'Persistence\ScheduledTasksDetailed.json' -Status Collected | Out-Null
}

<#
.FUNÇÃO: Invoke-IRRunKeysPersistence
.OBJETIVO: Coletar entradas Run e RunOnce para os escopos de máquina e usuário.
COMO FUNCIONA: Lê caminhos de Registro conhecidos, registra nome do valor, conteúdo
e caminho da chave. Exclui propriedades auxiliares do provider PowerShell.
LIMITES: Há variações por versão/arquitetura. Software legítimo usa essas chaves.
Não executa nem altera valores.
#>
function Invoke-IRRunKeysPersistence {
    Write-IRLog -Message 'Coletando chaves Run/RunOnce do Registro...' -Level INFO
    $registryPaths = @(
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce'
    )
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($regPath in $registryPaths) {
        try {
            if (!(Test-Path -LiteralPath $regPath)) { continue }
            $props = Get-ItemProperty -LiteralPath $regPath -ErrorAction Stop
            foreach ($prop in $props.PSObject.Properties) {
                # Ignora metadados do provider, que não são valores da chave.
                if ($prop.Name -match '^PS(Path|ParentPath|ChildName|Drive|Provider)$') { continue }
                $data = [string]$prop.Value
                $rows.Add([PSCustomObject]@{
                    CollectedAt = (Get-Date).ToString('o')
                    RegistryPath = $regPath
                    ValueName = $prop.Name
                    Command = $data
                    Heuristic = Get-IRPersistencePathAssessment -CommandLine $data
                })
            }
        } catch {
            Write-IRLog -Message ("Erro lendo {0}: {1}" -f $regPath, $_.Exception.Message) -Level WARN
        }
    }
    $items = @($rows.ToArray())
    Save-IRObject -InputObject $items -RelativePath 'Persistence\RunKeys.json' -Format json | Out-Null
    Save-IRObject -InputObject $items -RelativePath 'Persistence\RunKeys.csv' -Format csv | Out-Null
    Write-IRLog -Message ("Valores Run/RunOnce coletados: {0}" -f $items.Count) -Level SUCCESS
    Show-IRTable -Items $items -EmptyMessage 'Nenhum valor encontrado nas chaves Run/RunOnce consultadas.'
    Add-IRFinding -Module 'Persistence' -Category 'RunKeys' -Description ("Valores Run/RunOnce: {0}. Ausência de resultados não exclui outros mecanismos." -f $items.Count) -Risk Informational -Evidence 'Persistence\RunKeys.json' -Status Collected | Out-Null
}

<#
.FUNÇÃO: Invoke-IRStartupFoldersPersistence
.OBJETIVO: Listar itens nas pastas Startup do usuário atual e de todos os usuários.
COMO FUNCIONA: Enumera arquivos/atalhos, metadados e SHA256 quando for arquivo
legível. Os atalhos não são resolvidos e nada é aberto ou executado.
LIMITES: ACL, arquivos transitórios ou erros de leitura podem causar coleta parcial.
Pasta vazia não significa que não exista persistência por outro mecanismo.
#>
function Invoke-IRStartupFoldersPersistence {
    Write-IRLog -Message 'Inventariando pastas Startup...' -Level INFO
    $startupPaths = @(
        [PSCustomObject]@{Scope='CurrentUser'; Path=(Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup')},
        [PSCustomObject]@{Scope='AllUsers'; Path=(Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Startup')}
    )
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($folder in $startupPaths) {
        try {
            if (!(Test-Path -LiteralPath $folder.Path)) {
                $rows.Add([PSCustomObject]@{CollectedAt=(Get-Date).ToString('o'); Scope=$folder.Scope; Folder=$folder.Path; ItemName=$null; FullPath=$null; Extension=$null; LengthBytes=$null; Created=$null; Modified=$null; SHA256=$null; Status='Folder not present'})
                continue
            }
            $files = @(Get-ChildItem -LiteralPath $folder.Path -Force -ErrorAction Stop)
            foreach ($file in $files) {
                $hashValue = $null
                if (!$file.PSIsContainer) {
                    try { $hashValue = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256 -ErrorAction Stop).Hash }
                    catch { Write-IRLog -Message ("Hash não calculado para {0}: {1}" -f $file.FullName, $_.Exception.Message) -Level WARN }
                }
                $rows.Add([PSCustomObject]@{
                    CollectedAt = (Get-Date).ToString('o')
                    Scope = $folder.Scope
                    Folder = $folder.Path
                    ItemName = $file.Name
                    FullPath = $file.FullName
                    Extension = $file.Extension
                    LengthBytes = if ($file.PSIsContainer) { $null } else { $file.Length }
                    Created = $file.CreationTime.ToString('o')
                    Modified = $file.LastWriteTime.ToString('o')
                    SHA256 = $hashValue
                    Status = if ($file.PSIsContainer) { 'Directory' } else { 'Collected' }
                })
            }
        } catch {
            Write-IRLog -Message ("Erro na pasta Startup {0}: {1}" -f $folder.Path, $_.Exception.Message) -Level WARN
        }
    }
    $items = @($rows.ToArray())
    Save-IRObject -InputObject $items -RelativePath 'Persistence\StartupFolders.json' -Format json | Out-Null
    Save-IRObject -InputObject $items -RelativePath 'Persistence\StartupFolders.csv' -Format csv | Out-Null
    Write-IRLog -Message ("Itens Startup coletados: {0}" -f $items.Count) -Level SUCCESS
    Show-IRTable -Items $items -EmptyMessage 'Pastas Startup vazias ou não acessíveis.'
    Add-IRFinding -Module 'Persistence' -Category 'StartupFolders' -Description ("Itens Startup coletados: {0}. Destinos de atalhos não são interpretados nesta coleta." -f $items.Count) -Risk Informational -Evidence 'Persistence\StartupFolders.json' -Status Collected | Out-Null
}

<#
.FUNÇÃO: Invoke-IRWmiPersistence
.OBJETIVO: Coletar assinaturas permanentes de eventos WMI: filtros, consumidores
e bindings entre eles.
COMO FUNCIONA: Consulta as classes no namespace root\subscription e serializa
propriedades para revisão. Não invoca nem modifica consumidores.
LIMITES: Acesso pode ser restrito; propriedades podem variar e ser extensas.
Assinaturas WMI têm usos legítimos e exigem avaliação contextual.
#>
function Invoke-IRWmiPersistence {
    Write-IRLog -Message 'Coletando assinaturas permanentes WMI...' -Level INFO
    $classes = @(
        @{Class='__EventFilter'; Label='EventFilter'},
        @{Class='__EventConsumer'; Label='EventConsumer'},
        @{Class='__FilterToConsumerBinding'; Label='FilterToConsumerBinding'}
    )
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($item in $classes) {
        try {
            $instances = @(Get-CimInstance -Namespace 'root\subscription' -ClassName $item.Class -ErrorAction Stop)
            foreach ($instance in $instances) {
                $serialized = $null
                try { $serialized = ($instance | Select-Object * | ConvertTo-Json -Depth 5 -Compress) }
                catch { $serialized = [string]$instance }
                $rows.Add([PSCustomObject]@{
                    CollectedAt = (Get-Date).ToString('o')
                    ArtifactType = $item.Label
                    ClassName = $item.Class
                    Name = $instance.Name
                    Instance = $serialized
                })
            }
        } catch {
            Write-IRLog -Message ("Falha/limitação ao coletar WMI {0}: {1}" -f $item.Class, $_.Exception.Message) -Level WARN
        }
    }
    $items = @($rows.ToArray())
    Save-IRObject -InputObject $items -RelativePath 'Persistence\WmiPermanentEventSubscriptions.json' -Format json | Out-Null
    Save-IRObject -InputObject $items -RelativePath 'Persistence\WmiPermanentEventSubscriptions.csv' -Format csv | Out-Null
    Write-IRLog -Message ("Artefatos WMI coletados: {0}" -f $items.Count) -Level SUCCESS
    Show-IRTable -Items $items -EmptyMessage 'Nenhuma assinatura WMI retornada (ou coleta sem acesso).'
    Add-IRFinding -Module 'Persistence' -Category 'WmiPermanentEventSubscriptions' -Description ("Artefatos WMI coletados: {0}. Revise o conteúdo e confirme a legitimidade." -f $items.Count) -Risk Informational -Evidence 'Persistence\WmiPermanentEventSubscriptions.json' -Status Collected | Out-Null
}

<#
.FUNÇÃO: Invoke-IRPersistenceInvestigation
.OBJETIVO: Orquestrar as coletas da Sprint 4, com confirmação do operador.
COMO FUNCIONA: Apresenta escopo, pede confirmação e executa cada módulo em ordem.
Nenhuma ação encontrada é executada ou alterada. Cada módulo salva seu artefato
e registra um finding informativo.
#>
function Invoke-IRPersistenceInvestigation {
    Write-Host ''
    Write-Host 'SPRINT 4 — INVESTIGAÇÃO DE PERSISTÊNCIA E INICIALIZAÇÃO' -ForegroundColor Cyan
    Write-Host 'Serviços, tarefas, Run/RunOnce, Startup e assinaturas WMI.' -ForegroundColor Gray
    Write-Host 'Não executa, remove, desabilita ou modifica itens coletados.' -ForegroundColor Gray
    Write-Host 'Itens encontrados são pistas, não vereditos automáticos.' -ForegroundColor Yellow
    $confirm = Read-Host 'Deseja executar a investigação de persistência? (S/N)'
    if ($confirm -notmatch '^(S|s)') {
        Write-IRLog -Message 'Investigação de persistência cancelada pelo operador.'
        return
    }
    Invoke-IRServicesPersistence
    Invoke-IRScheduledTaskPersistence
    Invoke-IRRunKeysPersistence
    Invoke-IRStartupFoldersPersistence
    Invoke-IRWmiPersistence
    Write-IRLog -Message 'Investigação de persistência Sprint 4 concluída.' -Level SUCCESS
}


<#
===============================================================================
SPRINTS 5 A 8 — CUIDADOS PARA EXECUÇÃO EM MÁQUINA DE USUÁRIO REAL
===============================================================================
Estas sprints foram escritas pensando em um notebook/desktop em uso por uma pessoa,
não em um servidor de laboratório. Por isso:

- Tudo continua SOMENTE LEITURA em relação ao endpoint. O toolkit só grava dentro
  da pasta do incidente (e, na Sprint 8, o .zip ao lado dela).
- Toda varredura tem limites (profundidade, quantidade de arquivos, tamanho máximo
  para hash/cópia, número máximo de eventos) para não travar a máquina do usuário.
- Arquivos "somente na nuvem" (OneDrive/SharePoint, placeholders) NÃO são lidos:
  ler o conteúdo forçaria o download do arquivo, consumindo rede/disco e alterando
  o estado local. Eles são inventariados apenas pelos metadados.
- Arquivos abertos por outros programas são lidos com compartilhamento total
  (FileShare ReadWrite/Delete) para não bloquear o trabalho do usuário.
- Cópias preservadas recebem a extensão .evidence e atributo somente leitura,
  para evitar duplo clique acidental em um possível malware.
- O antivírus pode reagir às cópias preservadas (isso é esperado) e o pacote final
  pode conter dados pessoais do usuário: trate-o como material confidencial.
- Combine com o usuário/gestor a janela de execução: hash de muitos arquivos e
  consultas a logs grandes consomem CPU e disco por alguns minutos.
#>

<#
===============================================================================
FUNÇÕES AUXILIARES COMPARTILHADAS — SPRINTS 5 A 8
===============================================================================
#>

<#
.FUNÇÃO: Get-IRPropValue
.OBJETIVO: Ler uma propriedade de um objeto sem quebrar quando ela não existe.
.COMO FUNCIONA: Com Set-StrictMode 2.0 ativo, acessar $obj.PropriedadeInexistente gera
erro. Isso é comum ao reler JSON (campos opcionais) e em cmdlets cujas propriedades mudam
entre versões do Windows (ex.: Get-MpComputerStatus). A função consulta PSObject.Properties
(ou a chave, se for hashtable) e devolve o valor ou o padrão informado.
.QUANDO É ÚTIL: Sempre que o formato do objeto não é garantido.
#>
function Get-IRPropValue {
    param($InputObject, [string]$Name, $Default = $null)
    if ($null -eq $InputObject) { return $Default }
    if ($InputObject -is [System.Collections.IDictionary]) {
        if ($InputObject.Contains($Name)) { return $InputObject[$Name] }
        return $Default
    }
    $prop = $InputObject.PSObject.Properties[$Name]
    if ($null -eq $prop) { return $Default }
    return $prop.Value
}

<#
.FUNÇÃO: ConvertTo-IRIsoDate
.OBJETIVO: Converter datas de formatos variados para texto ISO 8601 (ex.: 2026-11-23T10:15:00-03:00).
.COMO FUNCIONA: Aceita [datetime], [DateTimeOffset], o formato "/Date(ms)/" que o Windows
PowerShell 5.1 grava no JSON, o objeto {value, DateTime} que o 5.1 gera para datas vindas de
Get-Date, e textos de data comuns. Retorna $null quando não reconhece a data.
.POR QUE: ISO 8601 ordena corretamente como texto, é legível e é igual no PS 5.1 e no PS 7.
.LIMITAÇÃO: Datas anteriores a 2000 são descartadas, porque o Windows usa valores como
1601-01-01 ou 1999-11-30 para "nunca" (ex.: tarefa que nunca executou).
#>
function ConvertTo-IRIsoDate {
    param($Value)
    if ($null -eq $Value) { return $null }

    $date = $null
    if ($Value -is [datetime]) { $date = $Value }
    elseif ($Value -is [System.DateTimeOffset]) { $date = $Value.LocalDateTime }
    elseif ($Value -isnot [string] -and $null -ne $Value.PSObject.Properties['value']) {
        # PS 5.1: {"value":"/Date(...)/","DisplayHint":2,"DateTime":"..."}
        return (ConvertTo-IRIsoDate -Value $Value.value)
    }
    else {
        $text = ([string]$Value).Trim()
        if ([string]::IsNullOrWhiteSpace($text)) { return $null }
        if ($text -match '^\\?/Date\((-?\d+)') {
            try { $date = [DateTimeOffset]::FromUnixTimeMilliseconds([int64]$Matches[1]).LocalDateTime } catch { return $null }
        }
        else {
            $parsed = [datetime]::MinValue
            if ([datetime]::TryParse($text, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind, [ref]$parsed)) { $date = $parsed }
            elseif ([datetime]::TryParse($text, [Globalization.CultureInfo]::CurrentCulture, [Globalization.DateTimeStyles]::None, [ref]$parsed)) { $date = $parsed }
            else { return $null }
        }
    }
    if ($null -eq $date -or $date.Year -lt 2000) { return $null }
    return $date.ToString('o')
}

<#
.FUNÇÃO: Read-IRPositiveInt
.OBJETIVO: Ler do operador um número inteiro positivo com padrão e máximo.
.COMO FUNCIONA: Aceita apenas dígitos (até 9, para evitar estouro), entre 1 e Maximum.
Entrada vazia usa o padrão; entrada inválida usa o padrão e avisa.
.POR QUE: Os limites protegem a máquina do usuário contra varreduras exageradas por erro de digitação.
#>
function Read-IRPositiveInt {
    param([string]$Prompt, [int]$Default, [int]$Maximum)
    $raw = Read-Host ("{0} (padrão {1}, máximo {2})" -f $Prompt, $Default, $Maximum)
    if ($raw -match '^\d{1,9}$') {
        $n = [int]$raw
        if ($n -ge 1 -and $n -le $Maximum) { return $n }
    }
    if (![string]::IsNullOrWhiteSpace($raw)) {
        Write-Host ("Valor inválido; usando {0}." -f $Default) -ForegroundColor Yellow
    }
    return $Default
}

<#
.FUNÇÃO: Test-IRCloudPlaceholder
.OBJETIVO: Identificar arquivos que estão só na nuvem (OneDrive/SharePoint/Files On-Demand).
.COMO FUNCIONA: Testa atributos do arquivo: Offline (0x1000), RecallOnOpen (0x40000) e
RecallOnDataAccess (0x400000). Esses atributos indicam que ler o conteúdo dispara download.
.POR QUE: Em máquina real, hashear/copiar placeholders baixaria arquivos do usuário,
consumindo banda e disco e alterando o estado local. Preferimos registrar e pular.
#>
function Test-IRCloudPlaceholder {
    param([System.IO.FileSystemInfo]$Item)
    $attr = [int64]$Item.Attributes
    return ((($attr -band 0x1000) -ne 0) -or (($attr -band 0x40000) -ne 0) -or (($attr -band 0x400000) -ne 0))
}

<#
.FUNÇÃO: Get-IRFreeSpaceBytes
.OBJETIVO: Descobrir o espaço livre da unidade onde fica um caminho.
.COMO FUNCIONA: Usa System.IO.DriveInfo na raiz do caminho. Retorna -1 se não conseguir
(ex.: caminho de rede UNC), e quem chama decide pedir confirmação.
.POR QUE: Copiar evidências ou gerar o .zip não pode lotar o disco do usuário.
#>
function Get-IRFreeSpaceBytes {
    param([string]$Path)
    try {
        $root = [System.IO.Path]::GetPathRoot($Path)
        $drive = [System.IO.DriveInfo]::new($root)
        return [int64]$drive.AvailableFreeSpace
    }
    catch { return -1 }
}

<#
.FUNÇÃO: Get-IRSha256
.OBJETIVO: Calcular SHA-256 de um arquivo sem bloquear outros programas.
.COMO FUNCIONA: Abre o arquivo apenas para leitura com FileShare ReadWrite+Delete e calcula
o hash em streaming (não carrega o arquivo inteiro na memória).
.POR QUE: Get-FileHash abre com FileShare.Read e falha em arquivos que o usuário está
editando (ex.: planilha aberta). Aqui a leitura convive com o uso normal da máquina.
.LIMITAÇÃO: Se o arquivo estiver sendo alterado durante a leitura, o hash reflete um
estado intermediário. Por isso a preservação compara hash do original e da cópia.
#>
function Get-IRSha256 {
    param([string]$Path)
    $stream = $null
    $sha = $null
    try {
        $stream = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]'ReadWrite, Delete')
        $sha = [System.Security.Cryptography.SHA256]::Create()
        $bytes = $sha.ComputeHash($stream)
        return ([System.BitConverter]::ToString($bytes) -replace '-', '')
    }
    finally {
        if ($null -ne $sha) { $sha.Dispose() }
        if ($null -ne $stream) { $stream.Dispose() }
    }
}

<#
.FUNÇÃO: Get-IRFileHeaderType
.OBJETIVO: Identificar o tipo real do arquivo pelos primeiros bytes ("assinatura mágica").
.COMO FUNCIONA: Lê até 4 bytes e compara com assinaturas conhecidas: MZ (executável
Windows), PK (ZIP, e também docx/xlsx/pptx/jar), %PDF, OLE (Office antigo/msi), Rar!, RTF.
.POR QUE: A extensão é apenas o nome. Um executável renomeado para .pdf ou .jpg é um truque
clássico; comparar extensão com conteúdo revela isso sem executar nada.
#>
function Get-IRFileHeaderType {
    param([string]$Path)
    $stream = $null
    try {
        $stream = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]'ReadWrite, Delete')
        $buffer = New-Object byte[] 4
        $read = $stream.Read($buffer, 0, 4)
        if ($read -lt 2) { return 'TooSmall' }
        if ($buffer[0] -eq 0x4D -and $buffer[1] -eq 0x5A) { return 'PE/MZ' }
        if ($buffer[0] -eq 0x50 -and $buffer[1] -eq 0x4B) { return 'ZIP/OOXML' }
        if ($read -ge 4) {
            if ($buffer[0] -eq 0x25 -and $buffer[1] -eq 0x50 -and $buffer[2] -eq 0x44 -and $buffer[3] -eq 0x46) { return 'PDF' }
            if ($buffer[0] -eq 0xD0 -and $buffer[1] -eq 0xCF -and $buffer[2] -eq 0x11 -and $buffer[3] -eq 0xE0) { return 'OLE/MSI/Office97' }
            if ($buffer[0] -eq 0x52 -and $buffer[1] -eq 0x61 -and $buffer[2] -eq 0x72 -and $buffer[3] -eq 0x21) { return 'RAR' }
            if ($buffer[0] -eq 0x7B -and $buffer[1] -eq 0x5C -and $buffer[2] -eq 0x72 -and $buffer[3] -eq 0x74) { return 'RTF' }
        }
        return 'Other'
    }
    catch { return 'ReadError' }
    finally { if ($null -ne $stream) { $stream.Dispose() } }
}

<#
.FUNÇÃO: Get-IRZoneIdentifier
.OBJETIVO: Ler a "Mark of the Web" (MotW) de um arquivo.
.COMO FUNCIONA: Navegadores e clientes de e-mail gravam um fluxo alternativo NTFS chamado
Zone.Identifier em arquivos baixados. Ele traz ZoneId (3 = Internet, 4 = Restrita) e, às
vezes, HostUrl (de onde veio) e ReferrerUrl (página de origem). Só lemos o fluxo.
.QUANDO É ÚTIL: Responder "de onde veio esse arquivo?" — muito valioso em phishing.
.LIMITAÇÃO: Nem todo programa grava MotW; extrair de zip/7z pode perder a marca; o próprio
usuário pode removê-la ("Desbloquear"). Ausência de MotW não prova origem local.
#>
function Get-IRZoneIdentifier {
    param([string]$Path)
    try {
        $lines = @(Get-Content -LiteralPath $Path -Stream 'Zone.Identifier' -ErrorAction Stop)
    }
    catch { return $null }
    $zoneId = $null
    $hostUrl = $null
    $referrerUrl = $null
    foreach ($line in $lines) {
        if ($line -match '^ZoneId=(\d+)') { $zoneId = [int]$Matches[1] }
        elseif ($line -match '^HostUrl=(.*)$') { $hostUrl = $Matches[1] }
        elseif ($line -match '^ReferrerUrl=(.*)$') { $referrerUrl = $Matches[1] }
    }
    return [PSCustomObject]@{ ZoneId = $zoneId; HostUrl = $hostUrl; ReferrerUrl = $referrerUrl }
}

<#
.FUNÇÃO: Copy-IRFileStream
.OBJETIVO: Copiar um arquivo sem bloqueá-lo e sem sobrescrever nada no destino.
.COMO FUNCIONA: Lê a origem com compartilhamento total e grava o destino com FileMode
CreateNew (falha se já existir — nunca sobrescreve evidência anterior).
.POR QUE: Copy-Item falha em arquivos abertos e preserva atributos que não queremos
(ex.: oculto). Aqui o controle é total e o comportamento é previsível.
#>
function Copy-IRFileStream {
    param([string]$Source, [string]$Destination)
    $in = $null
    $out = $null
    try {
        $in = [System.IO.File]::Open($Source, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]'ReadWrite, Delete')
        $out = [System.IO.File]::Open($Destination, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
        $in.CopyTo($out, 1048576)
    }
    finally {
        if ($null -ne $out) { $out.Dispose() }
        if ($null -ne $in) { $in.Dispose() }
    }
}

<#
.FUNÇÃO: Get-IRRegistryValue
.OBJETIVO: Ler um valor do Registro de forma tolerante.
.COMO FUNCIONA: Usa Get-ItemProperty -LiteralPath -Name; retorna $null se a chave ou o
valor não existirem ou se o acesso for negado. Apenas leitura.
.POR QUE: Muitas configurações de segurança só existem quando definidas por política;
"valor ausente" normalmente significa "padrão do Windows".
#>
function Get-IRRegistryValue {
    param([string]$Path, [string]$Name)
    try {
        $item = Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop
        return (Get-IRPropValue -InputObject $item -Name $Name)
    }
    catch { return $null }
}


<#
===============================================================================
SPRINT 5 — INVESTIGAÇÃO E COLETA DE EVIDÊNCIAS EM ARQUIVOS
===============================================================================
Objetivo: inventariar um diretório escolhido pelo analista, calcular hashes, aplicar
heurísticas simples de triagem e preservar cópias com manifesto de evidências.

Fluxo típico em um caso de phishing:
  1. Inventariar a pasta Downloads do usuário.
  2. Revisar os itens marcados "Review" (dupla extensão, executável disfarçado, MotW...).
  3. Preservar as cópias desses itens: o manifesto registra hash do original e da cópia.
  4. Usar o SHA256 para consulta em fonte de inteligência autorizada (fora do toolkit).
#>

<#
.FUNÇÃO: Get-IRFileTriageFlags
.OBJETIVO: Aplicar heurísticas de triagem a um arquivo inventariado.
.COMO FUNCIONA: Recebe nome, extensão, atributos, tipo pelo cabeçalho, MotW e datas. Devolve
dois conjuntos: Strong (sinais que justificam Attention=Review) e Info (contexto útil, mas
comum em arquivos legítimos). Strong:
  - Dupla extensão enganosa (fatura.pdf.exe).
  - Caractere RTLO (U+202E), que inverte a exibição do nome (ex.: "fatu[RTLO]fdp.exe").
  - Conteúdo executável (MZ) com extensão que não é de executável.
  - Executável/script oculto ou de sistema fora das pastas do Windows.
  - Executável/script/arquivo compactado baixado da internet (ZoneId 3 ou 4).
Info: executável/script, compactado, baixado da internet, recente.
.LIMITAÇÃO: Heurística não é veredito. Instaladores legítimos são executáveis baixados;
malware pode não acionar nenhuma regra.
#>
function Get-IRFileTriageFlags {
    param(
        [string]$Name,
        [string]$Extension,
        [bool]$IsHidden,
        [bool]$IsSystem,
        [string]$HeaderType,
        $ZoneId,
        [bool]$IsRecent,
        [int]$RecentDays
    )

    $strong = New-Object System.Collections.Generic.List[string]
    $info = New-Object System.Collections.Generic.List[string]

    $ext = ([string]$Extension).ToLowerInvariant()
    $executableExt = @('.exe','.dll','.scr','.com','.pif','.cpl','.sys','.ocx','.msi','.msp','.bat','.cmd','.ps1','.psm1','.vbs','.vbe','.js','.jse','.wsf','.wsh','.hta','.lnk','.jar','.iso','.img','.vhd','.vhdx','.reg','.inf')
    $peExt = @('.exe','.dll','.scr','.com','.pif','.cpl','.sys','.ocx','.drv','.efi','.mui','.ax','.node','.tlb','.winmd')
    $archiveExt = @('.zip','.rar','.7z','.gz','.tar','.cab')
    $isExecutable = $ext -in $executableExt
    $isArchive = $ext -in $archiveExt

    # Dupla extensão: um "documento" que termina em extensão executável.
    if ($Name -match '(?i)\.(pdf|docx?|xlsx?|pptx?|txt|rtf|jpe?g|png|gif|bmp|mp3|mp4|zip|rar|csv|html?)\s*\.(exe|scr|com|pif|bat|cmd|js|jse|vbs|vbe|wsf|ps1|hta|lnk|msi|jar)$') {
        $strong.Add('Dupla extensão enganosa')
    }
    # RTLO: caractere de controle que inverte o texto exibido no Explorer.
    if ($Name.IndexOf([char]0x202E) -ge 0) {
        $strong.Add('Nome contém caractere RTLO (U+202E)')
    }
    # Executável disfarçado: cabeçalho MZ com extensão de documento/imagem.
    if ($HeaderType -eq 'PE/MZ' -and $ext -notin $peExt) {
        $strong.Add('Conteúdo executável (MZ) com extensão não executável')
    }
    # Executável/script oculto: usuários comuns raramente têm isso fora do Windows.
    if ($isExecutable -and ($IsHidden -or $IsSystem)) {
        $strong.Add('Executável/script com atributo oculto/sistema')
    }
    # Baixado da internet: só é sinal forte para tipos que executam ou escondem conteúdo.
    $downloaded = ($null -ne $ZoneId -and [int]$ZoneId -ge 3)
    if ($downloaded -and ($isExecutable -or $isArchive)) {
        $strong.Add(('Executável/script/compactado baixado da internet (ZoneId {0})' -f $ZoneId))
    }

    if ($isExecutable) { $info.Add('Executável/script') }
    if ($isArchive) { $info.Add('Arquivo compactado') }
    if ($downloaded) { $info.Add(('Marca da internet (ZoneId {0})' -f $ZoneId)) }
    if ($IsRecent) { $info.Add(('Criado/modificado nos últimos {0} dias' -f $RecentDays)) }

    return [PSCustomObject]@{ Strong = @($strong); Info = @($info) }
}

<#
.FUNÇÃO: Invoke-IRFileInventory
.OBJETIVO: Inventariar um diretório escolhido pelo analista com metadados, hash e triagem.
.COMO FUNCIONA:
  1. Pede o diretório (padrão: Downloads do usuário) e valida que existe.
  2. Recusa a própria pasta do incidente e pede confirmação extra para raiz de disco,
     Windows e Program Files (varreduras enormes em máquina de usuário).
  3. Pede limites: recursão, profundidade, máximo de arquivos, tamanho máximo para hash.
  4. Percorre as pastas com uma fila própria (em vez de -Recurse) para:
     - pular junctions/links simbólicos (evita loops e saída da área escolhida);
     - respeitar profundidade e limite de arquivos com precisão.
  5. Para cada arquivo: metadados, placeholder de nuvem, cabeçalho, MotW, SHA256, heurísticas.
  6. Grava Files\FileInventory_<data>.json/.csv e um resumo com os parâmetros usados.
.POR QUE OS LIMITES: Em máquina real, uma varredura sem limite em C:\ pode levar horas,
aquecer o disco e atrapalhar o usuário. O resumo registra se o limite foi atingido
(Truncated), para o analista saber que a cobertura foi parcial.
.LIMITAÇÃO: LastAccessTime é pouco confiável (o Windows atualiza de forma preguiçosa ou
nem atualiza). Os metadados são lidos ANTES de abrirmos o arquivo para hash.
#>
function Invoke-IRFileInventory {
    Write-Host ''
    Write-Host 'SPRINT 5 — INVENTÁRIO DE ARQUIVOS' -ForegroundColor Cyan
    $defaultDir = Join-Path $env:USERPROFILE 'Downloads'
    $target = Read-Host ("Diretório a inventariar (ENTER = {0})" -f $defaultDir)
    $target = ([string]$target).Trim().Trim('"')
    if ([string]::IsNullOrWhiteSpace($target)) { $target = $defaultDir }

    if (!(Test-Path -LiteralPath $target -PathType Container)) {
        Write-IRLog -Message ("Diretório não encontrado ou inacessível: {0}" -f $target) -Level ERROR
        return
    }
    $target = (Resolve-Path -LiteralPath $target).ProviderPath.TrimEnd('\')
    if ($target -match '^[A-Za-z]:$') { $target = $target + '\' }

    # Nunca inventariar a própria pasta de evidências. Se o alvo estiver DENTRO dela, recusamos;
    # se o alvo CONTIVER a pasta do incidente (ex.: C:\), ela é pulada durante a varredura.
    $workspace = $script:IR.IncidentPath.TrimEnd('\')
    if ($target.TrimEnd('\').Equals($workspace, [StringComparison]::OrdinalIgnoreCase) -or
        $target.StartsWith($workspace + '\', [StringComparison]::OrdinalIgnoreCase)) {
        Write-Host 'O diretório escolhido está dentro da pasta do incidente. Escolha outro diretório.' -ForegroundColor Yellow
        Write-IRLog -Message ("Inventário recusado: diretório sobrepõe o workspace ({0})." -f $target) -Level WARN
        return
    }

    # Diretórios muito grandes exigem confirmação explícita.
    $heavy = @($env:SystemRoot, $env:ProgramFiles, ${env:ProgramFiles(x86)}) | Where-Object { $_ }
    $isHeavy = ($target -match '^[A-Za-z]:\\?$')
    foreach ($h in $heavy) { if ($target.StartsWith($h, [StringComparison]::OrdinalIgnoreCase)) { $isHeavy = $true } }
    if ($isHeavy) {
        Write-Host 'ATENÇÃO: este diretório é muito grande e a varredura pode deixar a máquina lenta.' -ForegroundColor Yellow
        $ok = Read-Host 'Digite CONFIRMO para continuar mesmo assim'
        if ($ok -ne 'CONFIRMO') { Write-IRLog -Message 'Inventário cancelado pelo operador.'; return }
    }

    $recurseAnswer = Read-Host 'Incluir subpastas? (S/N, padrão S)'
    $recurse = ($recurseAnswer -notmatch '^(N|n)')
    $maxDepth = 0
    if ($recurse) { $maxDepth = Read-IRPositiveInt -Prompt 'Profundidade máxima de subpastas' -Default 5 -Maximum 30 }
    $maxFiles = Read-IRPositiveInt -Prompt 'Máximo de arquivos' -Default 5000 -Maximum 100000
    $maxHashMB = Read-IRPositiveInt -Prompt 'Tamanho máximo para calcular hash (MB)' -Default 200 -Maximum 4096
    $recentDays = Read-IRPositiveInt -Prompt 'Considerar "recente" (dias)' -Default 7 -Maximum 365
    $maxHashBytes = [int64]$maxHashMB * 1MB
    $since = (Get-Date).AddDays(-$recentDays)

    Write-IRLog -Message ("Inventário iniciado: {0} | subpastas={1} | profundidade={2} | máx. arquivos={3} | hash até {4} MB" -f $target, $recurse, $maxDepth, $maxFiles, $maxHashMB)

    $rows = New-Object System.Collections.Generic.List[object]
    $queue = New-Object System.Collections.Generic.Queue[object]
    $queue.Enqueue([PSCustomObject]@{ Path = $target; Depth = 0 })
    $skippedReparse = New-Object System.Collections.Generic.List[string]
    $dirErrors = New-Object System.Collections.Generic.List[string]
    $truncated = $false
    $dirCount = 0

    while ($queue.Count -gt 0 -and !$truncated) {
        $current = $queue.Dequeue()
        $dirCount++
        $children = @()
        try {
            $children = @(Get-ChildItem -LiteralPath $current.Path -Force -ErrorAction Stop)
        }
        catch {
            $dirErrors.Add(('{0}: {1}' -f $current.Path, $_.Exception.Message))
            continue
        }

        foreach ($child in $children) {
            $isReparse = (($child.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)

            if ($child.PSIsContainer) {
                # Junction/symlink de pasta: não seguimos, apenas registramos.
                if ($isReparse) { $skippedReparse.Add($child.FullName); continue }
                # A pasta do incidente nunca entra no inventário.
                if ($child.FullName.TrimEnd('\').Equals($workspace, [StringComparison]::OrdinalIgnoreCase)) { continue }
                if ($recurse -and $current.Depth -lt $maxDepth) {
                    $queue.Enqueue([PSCustomObject]@{ Path = $child.FullName; Depth = $current.Depth + 1 })
                }
                continue
            }

            if ($rows.Count -ge $maxFiles) { $truncated = $true; break }

            # Metadados primeiro (antes de qualquer leitura de conteúdo).
            $isHidden = (($child.Attributes -band [System.IO.FileAttributes]::Hidden) -ne 0)
            $isSystem = (($child.Attributes -band [System.IO.FileAttributes]::System) -ne 0)
            $isPlaceholder = Test-IRCloudPlaceholder -Item $child
            $created = $child.CreationTime
            $modified = $child.LastWriteTime
            $accessed = $child.LastAccessTime
            $isRecent = ($created -ge $since -or $modified -ge $since)

            $header = 'NotRead'
            $hash = $null
            $hashStatus = 'NotComputed'
            $zone = $null

            if ($isPlaceholder) {
                $hashStatus = 'SkippedCloudPlaceholder'
                $header = 'SkippedCloudPlaceholder'
            }
            elseif ($isReparse) {
                $hashStatus = 'SkippedReparsePoint'
                $header = 'SkippedReparsePoint'
            }
            else {
                $zone = Get-IRZoneIdentifier -Path $child.FullName
                if ($child.Length -gt 0) { $header = Get-IRFileHeaderType -Path $child.FullName } else { $header = 'Empty' }
                if ($child.Length -gt $maxHashBytes) {
                    $hashStatus = 'SkippedTooLarge'
                }
                else {
                    try {
                        $hash = Get-IRSha256 -Path $child.FullName
                        $hashStatus = 'Computed'
                    }
                    catch {
                        $hashStatus = ('Error: {0}' -f $_.Exception.Message)
                    }
                }
            }

            $zoneId = Get-IRPropValue -InputObject $zone -Name 'ZoneId'
            $flags = Get-IRFileTriageFlags -Name $child.Name -Extension $child.Extension -IsHidden $isHidden -IsSystem $isSystem -HeaderType $header -ZoneId $zoneId -IsRecent $isRecent -RecentDays $recentDays

            $rows.Add([PSCustomObject]@{
                CollectedAt        = (Get-Date).ToString('o')
                FullName           = $child.FullName
                Name               = $child.Name
                Directory          = $child.DirectoryName
                Extension          = $child.Extension
                LengthBytes        = [int64]$child.Length
                CreationTime       = $created.ToString('o')
                LastWriteTime      = $modified.ToString('o')
                LastAccessTime     = $accessed.ToString('o')
                Attributes         = [string]$child.Attributes
                IsHidden           = $isHidden
                IsSystem           = $isSystem
                IsCloudPlaceholder = $isPlaceholder
                HeaderType         = $header
                SHA256             = $hash
                HashStatus         = $hashStatus
                ZoneId             = $zoneId
                HostUrl            = Get-IRPropValue -InputObject $zone -Name 'HostUrl'
                ReferrerUrl        = Get-IRPropValue -InputObject $zone -Name 'ReferrerUrl'
                StrongFlags        = ($flags.Strong -join '; ')
                InfoFlags          = ($flags.Info -join '; ')
                Attention          = if ($flags.Strong.Count -gt 0) { 'Review' } else { 'Informational' }
            })

            if (($rows.Count % 200) -eq 0) {
                Write-Progress -Activity 'Inventário de arquivos (Sprint 5)' -Status ('{0} arquivos processados' -f $rows.Count) -PercentComplete ([math]::Min(99, [int](100 * $rows.Count / $maxFiles)))
            }
        }
    }
    Write-Progress -Activity 'Inventário de arquivos (Sprint 5)' -Completed

    $items = @($rows.ToArray())
    $script:IR.LastFileInventory = $items
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $jsonRel = 'Files\FileInventory_{0}.json' -f $stamp
    Save-IRObject -InputObject $items -RelativePath $jsonRel -Format json | Out-Null
    Save-IRObject -InputObject $items -RelativePath ('Files\FileInventory_{0}.csv' -f $stamp) -Format csv | Out-Null

    $reviewItems = @($items | Where-Object { $_.Attention -eq 'Review' })
    $summary = [PSCustomObject]@{
        CollectedAt          = (Get-Date).ToString('o')
        TargetDirectory      = $target
        Recurse              = $recurse
        MaxDepth             = $maxDepth
        MaxFiles             = $maxFiles
        MaxHashMB            = $maxHashMB
        RecentDays           = $recentDays
        DirectoriesVisited   = $dirCount
        FilesInventoried     = $items.Count
        Truncated            = $truncated
        ReviewCount          = $reviewItems.Count
        CloudPlaceholders    = @($items | Where-Object { $_.IsCloudPlaceholder }).Count
        HashSkippedTooLarge  = @($items | Where-Object { $_.HashStatus -eq 'SkippedTooLarge' }).Count
        SkippedReparsePoints = @($skippedReparse)
        DirectoryErrors      = @($dirErrors)
    }
    Save-IRObject -InputObject $summary -RelativePath ('Files\FileInventory_{0}_Summary.json' -f $stamp) -Format json | Out-Null

    Write-Host ''
    Write-Host ("Arquivos: {0} | Para revisão: {1} | Pastas visitadas: {2} | Limite atingido: {3}" -f $items.Count, $reviewItems.Count, $dirCount, $truncated) -ForegroundColor Cyan
    if ($truncated) { Write-Host 'O limite de arquivos foi atingido: a cobertura do diretório é PARCIAL.' -ForegroundColor Yellow }
    if ($dirErrors.Count -gt 0) { Write-Host ("Pastas sem acesso: {0} (detalhes no resumo JSON)." -f $dirErrors.Count) -ForegroundColor Yellow }
    if ($reviewItems.Count -gt 0) {
        Write-Host 'Arquivos com sinais para revisão (não é confirmação de malware):' -ForegroundColor Yellow
        Show-IRTable -Items @($reviewItems | Select-Object Name, LengthBytes, HeaderType, ZoneId, StrongFlags)
    }
    else {
        Write-Host 'Nenhum sinal forte encontrado. Isso não comprova que os arquivos são seguros.' -ForegroundColor Yellow
    }

    Add-IRFinding -Module 'FileEvidence' -Category 'FileInventory' `
        -Description ("Inventário de {0}: {1} arquivos, {2} para revisão, limite atingido: {3}. Heurísticas são pistas." -f $target, $items.Count, $reviewItems.Count, $truncated) `
        -Risk Informational -Evidence $jsonRel -Status NeedsReview | Out-Null
}

<#
.FUNÇÃO: Save-IRPreservedCopies
.OBJETIVO: Preservar cópias de arquivos com cadeia de integridade (hash antes/depois).
.COMO FUNCIONA:
  1. Valida cada caminho (existe, é arquivo, não é placeholder de nuvem, respeita tamanho máximo).
  2. Soma o tamanho total e confere o espaço livre (exige margem de 1 GB).
  3. Pede confirmação mostrando quantidade e volume.
  4. Para cada arquivo: SHA256 do original -> cópia em Evidence\Preserved\EV-NNNN_nome.evidence
     -> SHA256 da cópia -> compara -> marca a cópia como somente leitura.
  5. Acrescenta as entradas ao manifesto da sessão (Evidence\EvidenceManifest.json/.csv).
.POR QUE .evidence: o Windows não executa um arquivo com essa extensão ao dar duplo clique,
reduzindo o risco de alguém abrir um malware preservado por engano.
.LIMITAÇÃO: Só copia o conteúdo principal. Fluxos alternativos (como Zone.Identifier) e ACLs
não vão junto — por isso a MotW fica registrada no inventário. Se o hash do original e da
cópia divergirem, o arquivo provavelmente mudou durante a cópia (registrado como HashMatch=False).
#>
function Save-IRPreservedCopies {
    param([string[]]$Paths, [string]$Reason = 'Selecionado pelo analista')

    $candidates = New-Object System.Collections.Generic.List[object]
    $maxCopyMB = Read-IRPositiveInt -Prompt 'Tamanho máximo por arquivo a copiar (MB)' -Default 200 -Maximum 4096
    $maxCopyBytes = [int64]$maxCopyMB * 1MB

    foreach ($p in @($Paths | Where-Object { $_ } | Select-Object -Unique)) {
        try { $f = Get-Item -LiteralPath $p -Force -ErrorAction Stop }
        catch { Write-IRLog -Message ("Não encontrado/inacessível, ignorado: {0}" -f $p) -Level WARN; continue }
        if ($f.PSIsContainer) { Write-IRLog -Message ("É uma pasta, ignorado: {0}" -f $p) -Level WARN; continue }
        if (Test-IRCloudPlaceholder -Item $f) { Write-IRLog -Message ("Somente na nuvem (não será baixado), ignorado: {0}" -f $p) -Level WARN; continue }
        if ($f.Length -gt $maxCopyBytes) { Write-IRLog -Message ("Acima de {0} MB, ignorado: {1}" -f $maxCopyMB, $p) -Level WARN; continue }
        $candidates.Add($f)
    }

    if ($candidates.Count -eq 0) {
        Write-Host 'Nenhum arquivo elegível para preservação.' -ForegroundColor Yellow
        return
    }

    $totalBytes = [int64](($candidates | Measure-Object -Property Length -Sum).Sum)
    $destDir = Join-Path $script:IR.IncidentPath 'Evidence\Preserved'
    if (!(Test-Path -LiteralPath $destDir)) { New-Item -ItemType Directory -Path $destDir -Force | Out-Null }
    $free = Get-IRFreeSpaceBytes -Path $destDir
    $margin = [int64]1GB

    Write-Host ("Arquivos a preservar: {0} | Total: {1:N1} MB | Espaço livre: {2}" -f $candidates.Count, ($totalBytes / 1MB), $(if ($free -ge 0) { '{0:N1} GB' -f ($free / 1GB) } else { 'desconhecido' })) -ForegroundColor Cyan
    if ($free -ge 0 -and ($totalBytes + $margin) -gt $free) {
        Write-IRLog -Message 'Espaço livre insuficiente (é exigida margem de 1 GB). Preservação cancelada.' -Level ERROR
        return
    }
    Write-Host 'As cópias podem ser detectadas pelo antivírus (esperado se forem maliciosas).' -ForegroundColor Yellow
    $confirm = Read-Host 'Confirmar preservação? (S/N)'
    if ($confirm -notmatch '^(S|s)') { Write-IRLog -Message 'Preservação cancelada pelo operador.'; return }

    $added = 0
    $mismatch = 0
    foreach ($f in $candidates) {
        $index = $script:IR.EvidenceManifest.Count + 1
        $evidenceId = 'EV-{0:D4}' -f $index
        # Nome seguro e curto: remove caracteres inválidos/RTLO e limita a 100 caracteres.
        $safeName = ($f.Name -replace '[\\/:*?"<>|\u202E]', '_')
        if ($safeName.Length -gt 100) { $safeName = $safeName.Substring(0, 100) }
        $destName = '{0}_{1}.evidence' -f $evidenceId, $safeName
        $destPath = Join-Path $destDir $destName

        $originalHash = $null
        $copyHash = $null
        $status = 'Preserved'
        try {
            $originalHash = Get-IRSha256 -Path $f.FullName
            Copy-IRFileStream -Source $f.FullName -Destination $destPath
            $copyHash = Get-IRSha256 -Path $destPath
            [System.IO.File]::SetAttributes($destPath, [System.IO.FileAttributes]::ReadOnly)
        }
        catch {
            $status = ('Error: {0}' -f $_.Exception.Message)
            Write-IRLog -Message ("Falha ao preservar {0}: {1}" -f $f.FullName, $_.Exception.Message) -Level ERROR
        }

        $match = ($null -ne $originalHash -and $originalHash -eq $copyHash)
        if ($status -eq 'Preserved' -and !$match) { $mismatch++; $status = 'PreservedHashMismatch' }

        $entry = [PSCustomObject]@{
            EvidenceId            = $evidenceId
            PreservedAt           = (Get-Date).ToString('o')
            CollectedBy           = [Security.Principal.WindowsIdentity]::GetCurrent().Name
            ComputerName          = $env:COMPUTERNAME
            OriginalPath          = $f.FullName
            OriginalLengthBytes   = [int64]$f.Length
            OriginalCreationTime  = $f.CreationTime.ToString('o')
            OriginalLastWriteTime = $f.LastWriteTime.ToString('o')
            OriginalSHA256        = $originalHash
            CopyRelativePath      = ('Evidence\Preserved\{0}' -f $destName)
            CopySHA256            = $copyHash
            HashMatch             = $match
            Reason                = $Reason
            Status                = $status
        }
        $script:IR.EvidenceManifest.Add($entry)
        if ($status -like 'Preserved*') { $added++ }
        Write-IRLog -Message ("{0}: {1} -> {2}" -f $evidenceId, $f.FullName, $status) -Level $(if ($status -eq 'Preserved') { 'SUCCESS' } else { 'WARN' })
    }

    Save-IRObject -InputObject @($script:IR.EvidenceManifest) -RelativePath 'Evidence\EvidenceManifest.json' -Format json | Out-Null
    Save-IRObject -InputObject @($script:IR.EvidenceManifest) -RelativePath 'Evidence\EvidenceManifest.csv' -Format csv | Out-Null

    Add-IRFinding -Module 'FileEvidence' -Category 'PreservedEvidence' `
        -Description ("Cópias preservadas: {0}; divergência de hash: {1}. Manifesto com hash do original e da cópia." -f $added, $mismatch) `
        -Risk Informational -Evidence 'Evidence\EvidenceManifest.json' -Status Collected | Out-Null
}

<#
.FUNÇÃO: Invoke-IRFileEvidenceMenu
.OBJETIVO: Submenu da Sprint 5 (opção 19 do menu principal).
.COMO FUNCIONA: Permite inventariar, preservar os itens marcados Review do último inventário,
preservar caminhos digitados manualmente e visualizar o manifesto. Volta com 0.
#>
function Invoke-IRFileEvidenceMenu {
    $inMenu = $true
    while ($inMenu) {
        Write-Host ''
        Write-Host 'SPRINT 5 — EVIDÊNCIAS EM ARQUIVOS' -ForegroundColor Cyan
        Write-Host ("Último inventário na sessão: {0} arquivos | Evidências preservadas: {1}" -f @($script:IR.LastFileInventory).Count, $script:IR.EvidenceManifest.Count) -ForegroundColor DarkGray
        Write-Host '  [1] Inventariar diretório (metadados, SHA256, heurísticas)'
        Write-Host '  [2] Preservar arquivos marcados "Review" no último inventário'
        Write-Host '  [3] Preservar arquivo(s) informando o caminho'
        Write-Host '  [4] Ver manifesto de evidências'
        Write-Host '  [0] Voltar'
        $c = Read-IRChoice -Prompt 'Opção'
        switch ($c) {
            '1' { Invoke-IRFileInventory; Pause-IR }
            '2' {
                $review = @($script:IR.LastFileInventory | Where-Object { $_.Attention -eq 'Review' })
                if ($review.Count -eq 0) { Write-Host 'Nenhum item "Review" no último inventário (ou nenhum inventário feito).' -ForegroundColor Yellow }
                else {
                    Show-IRTable -Items @($review | Select-Object Name, LengthBytes, StrongFlags)
                    Save-IRPreservedCopies -Paths @($review | ForEach-Object { $_.FullName }) -Reason 'Marcado Review no inventário (Sprint 5)'
                }
                Pause-IR
            }
            '3' {
                Write-Host 'Informe caminhos completos separados por ponto e vírgula (;).' -ForegroundColor Gray
                $raw = Read-Host 'Caminho(s)'
                $paths = @(([string]$raw).Split(';') | ForEach-Object { $_.Trim().Trim('"') } | Where-Object { $_ })
                $reason = Read-Host 'Motivo (ex.: anexo do e-mail de phishing)'
                if ([string]::IsNullOrWhiteSpace($reason)) { $reason = 'Selecionado pelo analista' }
                Save-IRPreservedCopies -Paths $paths -Reason $reason
                Pause-IR
            }
            '4' {
                Show-IRTable -Items @($script:IR.EvidenceManifest | Select-Object EvidenceId, OriginalPath, OriginalSHA256, HashMatch, Status) -EmptyMessage 'Nenhuma evidência preservada nesta sessão.'
                Pause-IR
            }
            '0' { $inMenu = $false }
            default { Write-Host 'Opção inválida.' -ForegroundColor Yellow }
        }
    }
}


<#
===============================================================================
SPRINT 6 — INVESTIGAÇÃO DE LOGS DE EVENTOS DO WINDOWS
===============================================================================
Objetivo: reunir, numa janela de tempo, os eventos que mais respondem perguntas de IR:
  - Quem entrou? (4624 logon, 4625 falha, 4648 credenciais explícitas, RDP)
  - Mexeram em contas/grupos? (4720, 4722, 4724, 4726, 4738, 4732, 4733)
  - Criaram persistência? (7045/4697 serviço, 4698/4702 tarefa, TaskScheduler 106/140/141)
  - Apagaram rastros? (1102 Security limpo, 104 System limpo)
  - O que executou? (4688, se a auditoria de criação de processos estiver ativa)

Muitos eventos de Security exigem sessão de Administrador e dependem da política de
auditoria. Por isso a sprint também registra COBERTURA: tamanho, quantidade e evento mais
antigo de cada log. Sem isso, "nenhum evento" pode ser só "log já rotacionado".
#>

<#
.FUNÇÃO: ConvertFrom-IREventRecord
.OBJETIVO: Transformar um EventLogRecord em objeto simples e exportável.
.COMO FUNCIONA: Converte o evento para XML e lê os campos de EventData (pares Name=valor)
e de UserData (usado por alguns logs, como RDP e limpeza de log). Usa XPath com
local-name() para não depender de namespace. Extrai campos comuns (usuário, tipo de logon,
IP de origem, processo, serviço/tarefa) e guarda o restante em EventData como texto.
.POR QUE XML: A propriedade Message é texto traduzido (muda com o idioma do Windows) e é
lenta; os campos do XML são estáveis e bons para filtrar e correlacionar.
#>
function ConvertFrom-IREventRecord {
    param($Record, [string]$Label, [string]$Category)

    $data = [ordered]@{}
    try {
        $xml = [xml]$Record.ToXml()
        foreach ($node in @($xml.SelectNodes("//*[local-name()='EventData']/*[local-name()='Data']"))) {
            $name = $node.GetAttribute('Name')
            if ([string]::IsNullOrWhiteSpace($name)) { $name = 'Data{0}' -f $data.Count }
            $data[$name] = $node.InnerText
        }
        foreach ($node in @($xml.SelectNodes("//*[local-name()='UserData']/*/*"))) {
            $data[$node.LocalName] = $node.InnerText
        }
    }
    catch {}

    # Primeiro campo existente de uma lista de nomes possíveis.
    $pick = {
        param([string[]]$Names)
        foreach ($n in $Names) {
            if ($data.Contains($n) -and ![string]::IsNullOrWhiteSpace([string]$data[$n]) -and [string]$data[$n] -ne '-') { return [string]$data[$n] }
        }
        return $null
    }

    $logonTypeNames = @{ '2'='Interactive'; '3'='Network'; '4'='Batch'; '5'='Service'; '7'='Unlock'; '8'='NetworkCleartext'; '9'='NewCredentials'; '10'='RemoteInteractive(RDP)'; '11'='CachedInteractive' }
    $logonType = & $pick @('LogonType')
    $logonTypeText = $null
    if ($logonType) {
        $logonTypeText = $logonType
        if ($logonTypeNames.ContainsKey($logonType)) { $logonTypeText = '{0} ({1})' -f $logonType, $logonTypeNames[$logonType] }
    }

    $message = $null
    try {
        $message = [string]$Record.Message
        if ($message.Length -gt 600) { $message = $message.Substring(0, 600) + '...' }
    } catch {}

    $dataText = (@($data.Keys | ForEach-Object { '{0}={1}' -f $_, $data[$_] }) -join '; ')
    if ($dataText.Length -gt 2000) { $dataText = $dataText.Substring(0, 2000) + '...' }

    return [PSCustomObject]@{
        TimeCreated    = ConvertTo-IRIsoDate -Value $Record.TimeCreated
        LogName        = $Record.LogName
        EventId        = [int]$Record.Id
        Provider       = $Record.ProviderName
        RecordId       = $Record.RecordId
        Category       = $Category
        Label          = $Label
        User           = & $pick @('TargetUserName','User','UserName','SubjectUserName','AccountName','Param1')
        Domain         = & $pick @('TargetDomainName','SubjectDomainName','Domain')
        LogonType      = $logonTypeText
        SourceAddress  = & $pick @('IpAddress','Address','ClientAddress','SourceNetworkAddress')
        Workstation    = & $pick @('WorkstationName','Workstation')
        ProcessOrImage = & $pick @('NewProcessName','ProcessName','ImagePath','ServiceFileName')
        CommandLine    = & $pick @('CommandLine')
        ServiceOrTask  = & $pick @('ServiceName','TaskName','param1')
        Status         = & $pick @('Status','FailureReason','SubStatus')
        EventData      = $dataText
        Message        = $message
    }
}

<#
.FUNÇÃO: Get-IREventLogCoverage
.OBJETIVO: Registrar o quanto de histórico cada log consultado realmente cobre.
.COMO FUNCIONA: Get-WinEvent -ListLog traz habilitado, modo, tamanho máximo/atual e número
de registros. Uma consulta -Oldest -MaxEvents 1 traz a data do evento mais antigo.
.QUANDO É ÚTIL: Se o Security log só cobre as últimas 6 horas, uma janela de 7 dias não
foi realmente analisada — e isso precisa constar no relatório.
#>
function Get-IREventLogCoverage {
    param([string[]]$LogNames)
    $rows = foreach ($log in @($LogNames | Select-Object -Unique)) {
        $info = $null
        $oldest = $null
        $err = $null
        try { $info = Get-WinEvent -ListLog $log -ErrorAction Stop } catch { $err = $_.Exception.Message }
        if ($info) {
            try { $oldest = (Get-WinEvent -LogName $log -Oldest -MaxEvents 1 -ErrorAction Stop).TimeCreated } catch {}
        }
        [PSCustomObject]@{
            LogName          = $log
            IsEnabled        = Get-IRPropValue -InputObject $info -Name 'IsEnabled'
            LogMode          = [string](Get-IRPropValue -InputObject $info -Name 'LogMode')
            RecordCount      = Get-IRPropValue -InputObject $info -Name 'RecordCount'
            FileSizeBytes    = Get-IRPropValue -InputObject $info -Name 'FileSize'
            MaximumSizeBytes = Get-IRPropValue -InputObject $info -Name 'MaximumSizeInBytes'
            OldestEvent      = ConvertTo-IRIsoDate -Value $oldest
            Error            = $err
        }
    }
    return @($rows)
}

<#
.FUNÇÃO: Invoke-IREventLogInvestigation
.OBJETIVO: Orquestrar a Sprint 6 (opção 20 do menu principal).
.COMO FUNCIONA:
  1. Pede janela (dias) e limite de eventos por consulta.
  2. Executa consultas por FilterHashtable (LogName + Id + StartTime), que filtram no
     próprio serviço de log e são muito mais leves que ler tudo e filtrar depois.
  3. Distingue "sem eventos" de "sem acesso" e de "log inexistente" no resumo.
  4. Gera resumos: falhas de logon por conta/origem, logons por tipo, RDP, contas criadas,
     serviços instalados (com heurística de caminho da Sprint 4) e limpeza de logs.
  5. Registra cobertura dos logs e, se Administrador, a política de auditoria (auditpol /get).
.LIMITAÇÃO: Se uma consulta atingir o limite, há mais eventos do que o coletado (Truncated).
Em estações, 4624 com tipo 5 (serviço) é muito comum e geralmente é ruído.
#>
function Invoke-IREventLogInvestigation {
    Write-Host ''
    Write-Host 'SPRINT 6 — INVESTIGAÇÃO DE LOGS DE EVENTOS' -ForegroundColor Cyan
    Write-Host 'Logons, contas, serviços, tarefas, RDP e limpeza de logs. Somente leitura.' -ForegroundColor Gray
    if (!$script:IR.IsAdmin) { Write-Host 'Sem Administrador, o log Security não será lido (a maioria dos eventos desta sprint).' -ForegroundColor Yellow }
    $confirm = Read-Host 'Deseja executar? (S/N)'
    if ($confirm -notmatch '^(S|s)') { Write-IRLog -Message 'Investigação de eventos cancelada pelo operador.'; return }

    $days = Read-IRPositiveInt -Prompt 'Janela em dias' -Default 7 -Maximum 90
    $maxEvents = Read-IRPositiveInt -Prompt 'Máximo de eventos por consulta' -Default 500 -Maximum 5000
    $start = (Get-Date).AddDays(-$days)

    $queries = @(
        @{ Log='Security'; Ids=@(4624); Label='Logon bem-sucedido'; Category='Logon' },
        @{ Log='Security'; Ids=@(4625); Label='Falha de logon'; Category='Logon' },
        @{ Log='Security'; Ids=@(4648); Label='Logon com credenciais explícitas'; Category='Logon' },
        @{ Log='Security'; Ids=@(4720,4722,4724,4726,4738); Label='Conta criada/habilitada/senha/removida/alterada'; Category='Account' },
        @{ Log='Security'; Ids=@(4732,4733); Label='Membro adicionado/removido de grupo local'; Category='Account' },
        @{ Log='Security'; Ids=@(4688); Label='Criação de processo (auditoria)'; Category='Execution' },
        @{ Log='Security'; Ids=@(4697); Label='Serviço instalado (Security)'; Category='Persistence' },
        @{ Log='Security'; Ids=@(4698,4699,4702); Label='Tarefa criada/removida/alterada (Security)'; Category='Persistence' },
        @{ Log='Security'; Ids=@(1102); Label='Log Security limpo'; Category='DefenseEvasion' },
        @{ Log='System'; Ids=@(7045); Provider='Service Control Manager'; Label='Serviço instalado'; Category='Persistence' },
        @{ Log='System'; Ids=@(7040); Provider='Service Control Manager'; Label='Tipo de inicialização de serviço alterado'; Category='Persistence' },
        @{ Log='System'; Ids=@(104); Provider='Microsoft-Windows-Eventlog'; Label='Log limpo (System)'; Category='DefenseEvasion' },
        @{ Log='Microsoft-Windows-TaskScheduler/Operational'; Ids=@(106,140,141); Label='Tarefa registrada/atualizada/removida'; Category='Persistence' },
        @{ Log='Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'; Ids=@(21,24,25); Label='Sessão iniciada/desconectada/reconectada'; Category='RemoteAccess' }
    )

    $all = New-Object System.Collections.Generic.List[object]
    $queryStatus = New-Object System.Collections.Generic.List[object]

    foreach ($q in $queries) {
        $filter = @{ LogName = $q.Log; Id = $q.Ids; StartTime = $start }
        if ($q.ContainsKey('Provider')) { $filter['ProviderName'] = $q.Provider }
        $status = 'OK'
        $count = 0
        try {
            $records = @(Get-WinEvent -FilterHashtable $filter -MaxEvents $maxEvents -ErrorAction Stop)
            foreach ($r in $records) { $all.Add((ConvertFrom-IREventRecord -Record $r -Label $q.Label -Category $q.Category)) }
            $count = $records.Count
            if ($count -ge $maxEvents) { $status = 'Truncated' }
        }
        catch {
            $fq = [string]$_.FullyQualifiedErrorId
            if ($fq -like 'NoMatchingEventsFound*') { $status = 'NoEvents' }
            elseif ($fq -like 'NoMatchingLogsFound*' -or $_.Exception.Message -match 'There is not an event log') { $status = 'LogNotFound' }
            elseif ($_.Exception -is [System.UnauthorizedAccessException] -or $_.Exception.Message -match '(?i)unauthorized|access is denied|acesso negado') { $status = 'AccessDenied' }
            else { $status = ('Error: {0}' -f $_.Exception.Message) }
        }
        $queryStatus.Add([PSCustomObject]@{ LogName = $q.Log; EventIds = ($q.Ids -join ','); Label = $q.Label; Collected = $count; Status = $status })
        Write-IRLog -Message ("{0} [{1}]: {2} ({3})" -f $q.Log, ($q.Ids -join ','), $count, $status) -Level $(if ($status -in @('OK','NoEvents')) { 'INFO' } else { 'WARN' })
    }

    $items = @($all.ToArray() | Sort-Object TimeCreated)
    Save-IRObject -InputObject $items -RelativePath 'Events\Sprint6_EventInvestigation.json' -Format json | Out-Null
    Save-IRObject -InputObject $items -RelativePath 'Events\Sprint6_EventInvestigation.csv' -Format csv | Out-Null
    Save-IRObject -InputObject @($queryStatus.ToArray()) -RelativePath 'Events\Sprint6_QueryStatus.json' -Format json | Out-Null

    # Cobertura dos logs consultados.
    $coverage = Get-IREventLogCoverage -LogNames @($queries | ForEach-Object { $_.Log })
    Save-IRObject -InputObject $coverage -RelativePath 'Events\LogCoverage.json' -Format json | Out-Null

    # Política de auditoria: auditpol /get só consulta. A saída vem no idioma do Windows,
    # por isso é guardada como texto bruto, sem interpretação automática.
    if ($script:IR.IsAdmin) {
        try {
            $audit = & auditpol.exe /get /category:* 2>&1
            Save-IRObject -InputObject $audit -RelativePath 'Events\AuditPolicy.txt' -Format txt | Out-Null
        } catch { Write-IRLog -Message ("auditpol indisponível: {0}" -f $_.Exception.Message) -Level WARN }
    }

    # ---------------- Resumos para triagem ----------------
    $failed = @($items | Where-Object { $_.EventId -eq 4625 })
    $failedSummary = @($failed | Group-Object -Property User, SourceAddress | Sort-Object Count -Descending | Select-Object -First 20 | ForEach-Object {
        $first = $_.Group[0]
        [PSCustomObject]@{ User = $first.User; SourceAddress = $first.SourceAddress; Failures = $_.Count; FirstSeen = ($_.Group | Select-Object -First 1).TimeCreated; LastSeen = ($_.Group | Select-Object -Last 1).TimeCreated }
    })
    Save-IRObject -InputObject $failedSummary -RelativePath 'Events\FailedLogonSummary.json' -Format json | Out-Null

    $successByType = @($items | Where-Object { $_.EventId -eq 4624 } | Group-Object LogonType | Sort-Object Count -Descending | Select-Object @{n='LogonType';e={$_.Name}}, Count)
    $rdpLogons = @($items | Where-Object { $_.EventId -eq 4624 -and $_.LogonType -like '10*' })
    $newServices = @($items | Where-Object { $_.EventId -in @(7045, 4697) } | ForEach-Object {
        $_ | Select-Object TimeCreated, ServiceOrTask, ProcessOrImage, @{n='PathHeuristic';e={ Get-IRPersistencePathAssessment -CommandLine ([string]$_.ProcessOrImage) }}
    })
    $accountChanges = @($items | Where-Object { $_.Category -eq 'Account' })
    $logCleared = @($items | Where-Object { $_.EventId -in @(1102, 104) })
    $bruteForce = @($failedSummary | Where-Object { $_.Failures -ge 10 })

    $summary = [PSCustomObject]@{
        CollectedAt             = (Get-Date).ToString('o')
        WindowDays              = $days
        WindowStart             = $start.ToString('o')
        MaxEventsPerQuery       = $maxEvents
        TotalEvents             = $items.Count
        SuccessfulLogonsByType  = $successByType
        RdpLogons               = $rdpLogons.Count
        FailedLogons            = $failed.Count
        AccountsWith10PlusFails = $bruteForce
        ServicesInstalled       = $newServices
        AccountChanges          = $accountChanges.Count
        LogClearedEvents        = $logCleared.Count
        QueriesNotOk            = @($queryStatus | Where-Object { $_.Status -notin @('OK','NoEvents') })
    }
    Save-IRObject -InputObject $summary -RelativePath 'Events\Sprint6_Summary.json' -Format json | Out-Null

    Write-Host ''
    Write-Host 'Situação das consultas:' -ForegroundColor Cyan
    Show-IRTable -Items @($queryStatus.ToArray())
    Write-Host 'Cobertura dos logs (evento mais antigo disponível):' -ForegroundColor Cyan
    Show-IRTable -Items @($coverage | Select-Object LogName, IsEnabled, RecordCount, OldestEvent, Error)
    if ($failedSummary.Count -gt 0) { Write-Host 'Falhas de logon (top por conta/origem):' -ForegroundColor Cyan; Show-IRTable -Items $failedSummary }
    if ($newServices.Count -gt 0) { Write-Host 'Serviços instalados na janela:' -ForegroundColor Yellow; Show-IRTable -Items $newServices }
    if ($logCleared.Count -gt 0) { Write-Host 'ATENÇÃO: há eventos de limpeza de log na janela.' -ForegroundColor Yellow; Show-IRTable -Items @($logCleared | Select-Object TimeCreated, LogName, EventId, User) }

    Add-IRFinding -Module 'EventLogs' -Category 'Sprint6Summary' -Description ("Eventos coletados: {0} em {1} dias; falhas de logon: {2}; logons RDP: {3}; alterações de conta: {4}." -f $items.Count, $days, $failed.Count, $rdpLogons.Count, $accountChanges.Count) -Risk Informational -Evidence 'Events\Sprint6_Summary.json' -Status NeedsReview | Out-Null
    if ($logCleared.Count -gt 0) {
        Add-IRFinding -Module 'EventLogs' -Category 'LogCleared' -Description ("Eventos de limpeza de log (1102/104): {0}. Confirmar se houve manutenção autorizada." -f $logCleared.Count) -Risk Medium -Evidence 'Events\Sprint6_EventInvestigation.json' -Status NeedsReview | Out-Null
    }
    if ($bruteForce.Count -gt 0) {
        Add-IRFinding -Module 'EventLogs' -Category 'RepeatedLogonFailures' -Description ("Combinações conta/origem com 10+ falhas: {0}. Pode ser tentativa de senha ou credencial salva antiga." -f $bruteForce.Count) -Risk Low -Evidence 'Events\FailedLogonSummary.json' -Status NeedsReview | Out-Null
    }
    if ($newServices.Count -gt 0) {
        Add-IRFinding -Module 'EventLogs' -Category 'ServicesInstalled' -Description ("Serviços instalados na janela: {0}. Correlacionar com Persistence\Services.json (Sprint 4)." -f $newServices.Count) -Risk Low -Evidence 'Events\Sprint6_Summary.json' -Status NeedsReview | Out-Null
    }
    $notCovered = @($queryStatus | Where-Object { $_.Status -eq 'AccessDenied' })
    if ($notCovered.Count -gt 0) {
        Add-IRFinding -Module 'EventLogs' -Category 'CoverageGap' -Description ("Consultas sem acesso: {0}. Repetir como Administrador para cobertura completa." -f $notCovered.Count) -Risk Unknown -Evidence 'Events\Sprint6_QueryStatus.json' -Status NeedsReview | Out-Null
    }
    Write-IRLog -Message 'Investigação de eventos Sprint 6 concluída.' -Level SUCCESS
}


<#
===============================================================================
SPRINT 7 — MICROSOFT DEFENDER E POSTURA DE SEGURANÇA (SOMENTE LEITURA)
===============================================================================
Objetivo: responder "as defesas estavam funcionando?" e "o atacante mexeu nelas?".
  - Estado do Defender (proteção em tempo real, assinaturas, Tamper Protection).
  - Antivírus registrados na Central de Segurança (inclui antivírus de terceiros).
  - Histórico de detecções e eventos operacionais do Defender.
  - Exclusões configuradas (atacantes criam exclusões para esconder malware).
  - Configurações relevantes: firewall, UAC, RDP, logging do PowerShell, Secure Boot,
    BitLocker, proteção LSA, WDigest, SMBv1.

IMPORTANTE: nenhuma configuração é alterada. Apenas cmdlets Get-* e leitura do Registro.
Os resultados ficam na pasta Defender\ do incidente.
#>

<#
.FUNÇÃO: Invoke-IRDefenderStatus
.OBJETIVO: Coletar o estado do Microsoft Defender e dos antivírus registrados.
.COMO FUNCIONA: Get-MpComputerStatus (se existir) e a classe AntiVirusProduct do namespace
root\SecurityCenter2 (só existe em Windows cliente). productState é decodificado de forma
aproximada: o formato não é documentado oficialmente, então o valor bruto é mantido.
.LIMITAÇÃO: Com antivírus de terceiros, o Defender pode estar em modo passivo/desativado
de propósito — isso é normal e o AMRunningMode ajuda a entender.
#>
function Invoke-IRDefenderStatus {
    Write-IRLog -Message 'Coletando estado do Microsoft Defender...'
    $status = $null
    if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) {
        try { $status = Get-MpComputerStatus -ErrorAction Stop }
        catch { Write-IRLog -Message ("Get-MpComputerStatus falhou: {0}" -f $_.Exception.Message) -Level WARN }
    }
    else { Write-IRLog -Message 'Módulo Defender indisponível nesta máquina.' -Level WARN }

    $fields = @('AMRunningMode','AMServiceEnabled','AntivirusEnabled','AntispywareEnabled','RealTimeProtectionEnabled','BehaviorMonitorEnabled','IoavProtectionEnabled','OnAccessProtectionEnabled','NISEnabled','IsTamperProtected','AntivirusSignatureVersion','AntivirusSignatureLastUpdated','AntivirusSignatureAge','QuickScanEndTime','FullScanEndTime','AMProductVersion','AMEngineVersion')
    $row = [ordered]@{ CollectedAt = (Get-Date).ToString('o'); Available = ($null -ne $status) }
    foreach ($f in $fields) {
        $v = Get-IRPropValue -InputObject $status -Name $f
        if ($v -is [datetime]) { $v = ConvertTo-IRIsoDate -Value $v }
        $row[$f] = $v
    }
    $defender = [PSCustomObject]$row
    Save-IRObject -InputObject $defender -RelativePath 'Defender\DefenderStatus.json' -Format json | Out-Null

    $avProducts = @()
    try {
        $avProducts = @(Get-CimInstance -Namespace 'root\SecurityCenter2' -ClassName AntiVirusProduct -ErrorAction Stop | ForEach-Object {
            $state = [int](Get-IRPropValue -InputObject $_ -Name 'productState' -Default 0)
            [PSCustomObject]@{
                DisplayName      = $_.displayName
                ProductExe       = $_.pathToSignedProductExe
                ProductStateRaw  = ('0x{0:X6}' -f $state)
                # Decodificação aproximada (não documentada): bits 12-15 = ligado; bits 4-7 = assinaturas.
                ApproxEnabled    = ((($state -shr 12) -band 0xF) -eq 1)
                ApproxUpToDate   = ((($state -shr 4) -band 0xF) -eq 0)
                Timestamp        = Get-IRPropValue -InputObject $_ -Name 'timestamp'
            }
        })
    }
    catch { Write-IRLog -Message ("SecurityCenter2 indisponível (comum em Windows Server): {0}" -f $_.Exception.Message) -Level WARN }
    Save-IRObject -InputObject $avProducts -RelativePath 'Defender\RegisteredAntivirus.json' -Format json | Out-Null

    Write-Host 'Estado do Defender:' -ForegroundColor Cyan
    $defender | Format-List | Out-Host
    Show-IRTable -Items $avProducts -EmptyMessage 'Nenhum antivírus registrado retornado pela Central de Segurança.'

    if ($null -ne $status) {
        if ($defender.RealTimeProtectionEnabled -eq $false) {
            $note = if (@($avProducts | Where-Object { $_.DisplayName -notmatch 'Defender' -and $_.ApproxEnabled }).Count -gt 0) { 'Há outro antivírus ativo registrado; pode ser esperado.' } else { 'Nenhum outro antivírus ativo foi identificado.' }
            Add-IRFinding -Module 'Defender' -Category 'RealTimeProtection' -Description ("Proteção em tempo real do Defender desativada. {0}" -f $note) -Risk Medium -Evidence 'Defender\DefenderStatus.json' -Status NeedsReview | Out-Null
        }
        $age = Get-IRPropValue -InputObject $status -Name 'AntivirusSignatureAge'
        if ($null -ne $age -and [int]$age -gt 7) {
            Add-IRFinding -Module 'Defender' -Category 'SignatureAge' -Description ("Assinaturas do Defender com {0} dias." -f $age) -Risk Low -Evidence 'Defender\DefenderStatus.json' -Status NeedsReview | Out-Null
        }
        if ($defender.IsTamperProtected -eq $false) {
            Add-IRFinding -Module 'Defender' -Category 'TamperProtection' -Description 'Tamper Protection desativada: configurações do Defender podem ser alteradas por processos locais.' -Risk Low -Evidence 'Defender\DefenderStatus.json' -Status NeedsReview | Out-Null
        }
    }
    Add-IRFinding -Module 'Defender' -Category 'DefenderStatus' -Description ("Estado do Defender coletado (disponível: {0}); antivírus registrados: {1}." -f ($null -ne $status), $avProducts.Count) -Risk Informational -Evidence 'Defender\DefenderStatus.json' -Status Collected | Out-Null
}

<#
.FUNÇÃO: Invoke-IRDefenderDetections
.OBJETIVO: Coletar o histórico de ameaças detectadas pelo Defender.
.COMO FUNCIONA: Get-MpThreatDetection traz cada detecção (quando, arquivo/recurso, processo,
usuário, ação). Get-MpThreat traz nome e severidade da ameaça; os dois são unidos por ThreatID.
.QUANDO É ÚTIL: Uma detecção "removida" não encerra o caso — mostra QUANDO e ONDE o
atacante tentou algo, e ajuda a montar a timeline (Sprint 8).
#>
function Invoke-IRDefenderDetections {
    Write-IRLog -Message 'Coletando histórico de detecções do Defender...'
    if (!(Get-Command Get-MpThreatDetection -ErrorAction SilentlyContinue)) {
        Write-IRLog -Message 'Get-MpThreatDetection indisponível.' -Level WARN
        return
    }
    $threats = @{}
    try {
        foreach ($t in @(Get-MpThreat -ErrorAction Stop)) { $threats[[string]$t.ThreatID] = $t }
    } catch {}

    $rows = @()
    try {
        $rows = @(Get-MpThreatDetection -ErrorAction Stop | ForEach-Object {
            $tid = [string](Get-IRPropValue -InputObject $_ -Name 'ThreatID')
            $t = $null
            if ($threats.ContainsKey($tid)) { $t = $threats[$tid] }
            [PSCustomObject]@{
                ThreatID                   = $tid
                ThreatName                 = Get-IRPropValue -InputObject $t -Name 'ThreatName'
                SeverityID                 = Get-IRPropValue -InputObject $t -Name 'SeverityID'
                InitialDetectionTime       = ConvertTo-IRIsoDate -Value (Get-IRPropValue -InputObject $_ -Name 'InitialDetectionTime')
                LastThreatStatusChangeTime = ConvertTo-IRIsoDate -Value (Get-IRPropValue -InputObject $_ -Name 'LastThreatStatusChangeTime')
                RemediationTime            = ConvertTo-IRIsoDate -Value (Get-IRPropValue -InputObject $_ -Name 'RemediationTime')
                ActionSuccess              = Get-IRPropValue -InputObject $_ -Name 'ActionSuccess'
                ThreatStatusID             = Get-IRPropValue -InputObject $_ -Name 'ThreatStatusID'
                ProcessName                = Get-IRPropValue -InputObject $_ -Name 'ProcessName'
                DomainUser                 = Get-IRPropValue -InputObject $_ -Name 'DomainUser'
                Resources                  = (@(Get-IRPropValue -InputObject $_ -Name 'Resources') -join ' | ')
            }
        })
    }
    catch { Write-IRLog -Message ("Falha ao consultar detecções: {0}" -f $_.Exception.Message) -Level WARN }

    $rows = @($rows | Sort-Object InitialDetectionTime)
    Save-IRObject -InputObject $rows -RelativePath 'Defender\ThreatDetections.json' -Format json | Out-Null
    Save-IRObject -InputObject $rows -RelativePath 'Defender\ThreatDetections.csv' -Format csv | Out-Null
    Show-IRTable -Items @($rows | Select-Object InitialDetectionTime, ThreatName, ActionSuccess, ProcessName, Resources) -EmptyMessage 'Nenhuma detecção registrada no histórico local.'
    $risk = if ($rows.Count -gt 0) { 'Medium' } else { 'Informational' }
    Add-IRFinding -Module 'Defender' -Category 'ThreatDetections' -Description ("Detecções no histórico local do Defender: {0}. O histórico pode ter sido limpo ou expirado." -f $rows.Count) -Risk $risk -Evidence 'Defender\ThreatDetections.json' -Status NeedsReview | Out-Null
}

<#
.FUNÇÃO: Invoke-IRDefenderPreferences
.OBJETIVO: Coletar exclusões e preferências de proteção do Defender.
.COMO FUNCIONA: Get-MpPreference retorna exclusões (caminhos, extensões, processos, IPs) e
opções como DisableRealtimeMonitoring. Sem Administrador, as exclusões aparecem como
"N/A: Must be an administrator..." — registramos como RequiresAdmin.
.POR QUE: Criar exclusão é técnica comum de atacante para esconder o malware do antivírus.
Exclusões amplas (disco inteiro, %TEMP%, AppData, .exe, powershell.exe) merecem revisão.
#>
function Invoke-IRDefenderPreferences {
    Write-IRLog -Message 'Coletando preferências e exclusões do Defender...'
    if (!(Get-Command Get-MpPreference -ErrorAction SilentlyContinue)) {
        Write-IRLog -Message 'Get-MpPreference indisponível.' -Level WARN
        return
    }
    try { $pref = Get-MpPreference -ErrorAction Stop }
    catch { Write-IRLog -Message ("Get-MpPreference falhou: {0}" -f $_.Exception.Message) -Level WARN; return }

    $exclusionRows = New-Object System.Collections.Generic.List[object]
    $requiresAdmin = $false
    foreach ($kind in @('ExclusionPath','ExclusionExtension','ExclusionProcess','ExclusionIpAddress')) {
        foreach ($value in @(Get-IRPropValue -InputObject $pref -Name $kind) | Where-Object { $_ }) {
            $v = [string]$value
            if ($v -match '^N/A') { $requiresAdmin = $true; continue }
            $attention = 'Informational'
            $note = $null
            if ($v -match '^[A-Za-z]:\\?$' -or $v -match '(?i)\\(Temp|AppData|Downloads|Public|Users)(\\|$)|%temp%|%appdata%') { $attention = 'Review'; $note = 'Exclusão ampla ou em pasta gravável pelo usuário' }
            if ($kind -eq 'ExclusionExtension' -and $v -match '(?i)^\.?(exe|dll|ps1|bat|cmd|vbs|js|hta|scr)$') { $attention = 'Review'; $note = 'Extensão executável excluída' }
            if ($kind -eq 'ExclusionProcess' -and $v -match '(?i)(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32)(\.exe)?$') { $attention = 'Review'; $note = 'Interpretador/utilitário de sistema excluído' }
            $exclusionRows.Add([PSCustomObject]@{ Type = $kind; Value = $v; Attention = $attention; Note = $note })
        }
    }

    $prefFields = @('DisableRealtimeMonitoring','DisableBehaviorMonitoring','DisableIOAVProtection','DisableScriptScanning','DisableArchiveScanning','DisableBlockAtFirstSeen','MAPSReporting','SubmitSamplesConsent','PUAProtection','EnableControlledFolderAccess','EnableNetworkProtection','SignatureUpdateInterval')
    $prefRow = [ordered]@{ CollectedAt = (Get-Date).ToString('o'); ExclusionsRequireAdmin = $requiresAdmin }
    foreach ($f in $prefFields) { $prefRow[$f] = Get-IRPropValue -InputObject $pref -Name $f }
    $prefObj = [PSCustomObject]$prefRow

    $exclusions = @($exclusionRows.ToArray())
    Save-IRObject -InputObject $prefObj -RelativePath 'Defender\DefenderPreferences.json' -Format json | Out-Null
    Save-IRObject -InputObject $exclusions -RelativePath 'Defender\DefenderExclusions.json' -Format json | Out-Null

    if ($requiresAdmin) { Write-Host 'As exclusões só podem ser lidas como Administrador.' -ForegroundColor Yellow }
    Show-IRTable -Items $exclusions -EmptyMessage 'Nenhuma exclusão retornada.'
    $reviewEx = @($exclusions | Where-Object { $_.Attention -eq 'Review' })
    if ($reviewEx.Count -gt 0) {
        Add-IRFinding -Module 'Defender' -Category 'DefenderExclusions' -Description ("Exclusões do Defender que merecem revisão: {0} (de {1}). Confirmar quem criou e por quê." -f $reviewEx.Count, $exclusions.Count) -Risk Medium -Evidence 'Defender\DefenderExclusions.json' -Status NeedsReview | Out-Null
    }
    else {
        Add-IRFinding -Module 'Defender' -Category 'DefenderExclusions' -Description ("Exclusões coletadas: {0}; leitura exige admin: {1}." -f $exclusions.Count, $requiresAdmin) -Risk Informational -Evidence 'Defender\DefenderExclusions.json' -Status Collected | Out-Null
    }
}

<#
.FUNÇÃO: Invoke-IRDefenderEvents
.OBJETIVO: Coletar eventos operacionais do Defender numa janela de tempo.
.COMO FUNCIONA: Lê o log Microsoft-Windows-Windows Defender/Operational filtrando IDs úteis:
  1006/1007/1008/1015 = malware encontrado/ação/falha/comportamento suspeito;
  1116/1117/1118/1119 = detecção e resultado da remediação;
  5001 = proteção em tempo real desativada; 5004/5007 = configuração alterada;
  5010/5012 = verificação de spyware/vírus desativada; 5013 = Tamper Protection bloqueou alteração.
Reaproveita ConvertFrom-IREventRecord (Sprint 6).
.QUANDO É ÚTIL: 5001/5007 próximos de uma detecção podem indicar tentativa de desligar a defesa.
#>
function Invoke-IRDefenderEvents {
    param([int]$Days = 30)
    Write-IRLog -Message 'Coletando eventos operacionais do Defender...'
    $filter = @{ LogName = 'Microsoft-Windows-Windows Defender/Operational'; Id = @(1006,1007,1008,1015,1116,1117,1118,1119,5001,5004,5007,5010,5012,5013); StartTime = (Get-Date).AddDays(-$Days) }
    $rows = @()
    try {
        $rows = @(Get-WinEvent -FilterHashtable $filter -MaxEvents 2000 -ErrorAction Stop | ForEach-Object { ConvertFrom-IREventRecord -Record $_ -Label 'Defender Operational' -Category 'Defender' })
    }
    catch {
        if ([string]$_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { Write-IRLog -Message ("Eventos do Defender indisponíveis: {0}" -f $_.Exception.Message) -Level WARN }
    }
    $rows = @($rows | Sort-Object TimeCreated)
    Save-IRObject -InputObject $rows -RelativePath 'Defender\DefenderEvents.json' -Format json | Out-Null
    Save-IRObject -InputObject $rows -RelativePath 'Defender\DefenderEvents.csv' -Format csv | Out-Null
    Show-IRTable -Items @($rows | Select-Object TimeCreated, EventId, ProcessOrImage, User | Select-Object -Last 30) -EmptyMessage 'Nenhum evento relevante do Defender na janela.'

    $tamper = @($rows | Where-Object { $_.EventId -in @(5001,5004,5007,5010,5012) })
    if ($tamper.Count -gt 0) {
        Add-IRFinding -Module 'Defender' -Category 'DefenderConfigChanges' -Description ("Eventos de desativação/alteração de configuração do Defender: {0}. Correlacionar com horário das detecções e logons." -f $tamper.Count) -Risk Medium -Evidence 'Defender\DefenderEvents.json' -Status NeedsReview | Out-Null
    }
    Add-IRFinding -Module 'Defender' -Category 'DefenderEvents' -Description ("Eventos operacionais do Defender em {0} dias: {1}." -f $Days, $rows.Count) -Risk Informational -Evidence 'Defender\DefenderEvents.json' -Status Collected | Out-Null
}

<#
.FUNÇÃO: Invoke-IRSecurityConfiguration
.OBJETIVO: Registrar configurações de segurança que mudam a interpretação do incidente.
.COMO FUNCIONA: Cada verificação gera uma linha (Área, Configuração, Valor, Observação,
Attention). Todas são leituras: Get-NetFirewallProfile, Registro, Confirm-SecureBootUEFI,
Get-BitLockerVolume e Get-SmbServerConfiguration. Falhas viram "Indisponível".
.POR QUE CADA ITEM:
  - Firewall desligado facilita acesso remoto.
  - UAC desativado (EnableLUA=0) permite elevação silenciosa.
  - RDP habilitado sem NLA amplia superfície de ataque.
  - Logging do PowerShell define se as Sprints 1 e 6 conseguem ver scripts.
  - WDigest UseLogonCredential=1 deixa senhas em texto claro na memória (roubo de credenciais).
  - LSA RunAsPPL protege o lsass contra dump de credenciais.
  - SMBv1 é protocolo antigo explorado por worms.
  - BitLocker/Secure Boot indicam proteção do disco e da inicialização.
#>
function Invoke-IRSecurityConfiguration {
    Write-IRLog -Message 'Coletando configurações de segurança do endpoint...'
    $checks = New-Object System.Collections.Generic.List[object]
    $add = {
        param([string]$Area, [string]$Setting, $Value, [string]$Note, [string]$Attention = 'Informational')
        $checks.Add([PSCustomObject]@{ Area = $Area; Setting = $Setting; Value = [string]$Value; Note = $Note; Attention = $Attention })
    }

    # Firewall
    try {
        foreach ($p in @(Get-NetFirewallProfile -ErrorAction Stop)) {
            $att = if ($p.Enabled -eq $false) { 'Review' } else { 'Informational' }
            & $add 'Firewall' ('Perfil {0}' -f $p.Name) ('Enabled={0}; Inbound={1}; Outbound={2}; LogBlocked={3}' -f $p.Enabled, $p.DefaultInboundAction, $p.DefaultOutboundAction, $p.LogBlocked) $(if ($att -eq 'Review') { 'Perfil de firewall desativado' } else { $null }) $att
        }
    } catch { & $add 'Firewall' 'Perfis' 'Indisponível' $_.Exception.Message 'Unknown' }

    # UAC
    $policies = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    $lua = Get-IRRegistryValue -Path $policies -Name 'EnableLUA'
    & $add 'UAC' 'EnableLUA' $lua $(if ($lua -eq 0) { 'UAC desativado' } else { $null }) $(if ($lua -eq 0) { 'Review' } else { 'Informational' })
    $cpba = Get-IRRegistryValue -Path $policies -Name 'ConsentPromptBehaviorAdmin'
    & $add 'UAC' 'ConsentPromptBehaviorAdmin' $cpba $(if ($cpba -eq 0) { 'Elevação sem perguntar ao administrador' } else { $null }) $(if ($cpba -eq 0) { 'Review' } else { 'Informational' })

    # RDP
    $ts = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
    $deny = Get-IRRegistryValue -Path $ts -Name 'fDenyTSConnections'
    $nla = Get-IRRegistryValue -Path ($ts + '\WinStations\RDP-Tcp') -Name 'UserAuthentication'
    $rdpOn = ($deny -eq 0)
    & $add 'RDP' 'fDenyTSConnections' $deny $(if ($rdpOn) { 'Área de Trabalho Remota habilitada' } else { $null }) 'Informational'
    & $add 'RDP' 'NLA (UserAuthentication)' $nla $(if ($rdpOn -and $nla -eq 0) { 'RDP habilitado sem NLA' } else { $null }) $(if ($rdpOn -and $nla -eq 0) { 'Review' } else { 'Informational' })

    # Logging do PowerShell (políticas)
    $psPol = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
    & $add 'PowerShellLogging' 'ScriptBlockLogging' (Get-IRRegistryValue -Path ($psPol + '\ScriptBlockLogging') -Name 'EnableScriptBlockLogging') 'Ausente = padrão (apenas blocos suspeitos são registrados)'
    & $add 'PowerShellLogging' 'ModuleLogging' (Get-IRRegistryValue -Path ($psPol + '\ModuleLogging') -Name 'EnableModuleLogging') $null
    & $add 'PowerShellLogging' 'Transcription' (Get-IRRegistryValue -Path ($psPol + '\Transcription') -Name 'EnableTranscripting') ('OutputDirectory={0}' -f (Get-IRRegistryValue -Path ($psPol + '\Transcription') -Name 'OutputDirectory'))

    # Credenciais
    $wdigest = Get-IRRegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' -Name 'UseLogonCredential'
    & $add 'Credentials' 'WDigest UseLogonCredential' $wdigest $(if ($wdigest -eq 1) { 'Senhas em texto claro na memória (técnica comum de atacante)' } else { 'Ausente/0 = seguro (padrão)' }) $(if ($wdigest -eq 1) { 'Review' } else { 'Informational' })
    & $add 'Credentials' 'LSA RunAsPPL' (Get-IRRegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name 'RunAsPPL') 'Ausente/0 = lsass sem proteção PPL'

    # Secure Boot (exige admin; falha em BIOS legado)
    try { & $add 'Boot' 'SecureBoot' (Confirm-SecureBootUEFI -ErrorAction Stop) $null }
    catch { & $add 'Boot' 'SecureBoot' 'Indisponível' $_.Exception.Message 'Unknown' }

    # BitLocker (exige admin)
    if (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue) {
        try {
            foreach ($v in @(Get-BitLockerVolume -ErrorAction Stop)) {
                & $add 'BitLocker' ('Volume {0}' -f $v.MountPoint) ('VolumeStatus={0}; Protection={1}; Encrypted={2}%' -f $v.VolumeStatus, $v.ProtectionStatus, $v.EncryptionPercentage) $null
            }
        } catch { & $add 'BitLocker' 'Volumes' 'Indisponível' $_.Exception.Message 'Unknown' }
    }

    # SMBv1
    if (Get-Command Get-SmbServerConfiguration -ErrorAction SilentlyContinue) {
        try {
            $smb1 = (Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol
            & $add 'Network' 'SMBv1 (servidor)' $smb1 $(if ($smb1) { 'Protocolo legado habilitado' } else { $null }) $(if ($smb1) { 'Review' } else { 'Informational' })
        } catch { & $add 'Network' 'SMBv1 (servidor)' 'Indisponível' $_.Exception.Message 'Unknown' }
    }

    $items = @($checks.ToArray())
    Save-IRObject -InputObject $items -RelativePath 'Defender\SecurityConfiguration.json' -Format json | Out-Null
    Save-IRObject -InputObject $items -RelativePath 'Defender\SecurityConfiguration.csv' -Format csv | Out-Null
    Show-IRTable -Items $items
    $review = @($items | Where-Object { $_.Attention -eq 'Review' })
    $risk = if ($review.Count -gt 0) { 'Low' } else { 'Informational' }
    Add-IRFinding -Module 'SecurityPosture' -Category 'SecurityConfiguration' -Description ("Configurações verificadas: {0}; para revisão: {1} ({2})." -f $items.Count, $review.Count, (($review | ForEach-Object { $_.Setting }) -join ', ')) -Risk $risk -Evidence 'Defender\SecurityConfiguration.json' -Status NeedsReview | Out-Null
}

<#
.FUNÇÃO: Invoke-IRSecurityPostureInvestigation
.OBJETIVO: Orquestrar a Sprint 7 (opção 21 do menu principal), com confirmação.
.COMO FUNCIONA: Executa estado do Defender, detecções, preferências/exclusões, eventos do
Defender e configurações de segurança. Nenhuma configuração é alterada.
#>
function Invoke-IRSecurityPostureInvestigation {
    Write-Host ''
    Write-Host 'SPRINT 7 — DEFENDER E POSTURA DE SEGURANÇA' -ForegroundColor Cyan
    Write-Host 'Somente leitura: estado, detecções, exclusões, eventos e configurações.' -ForegroundColor Gray
    if (!$script:IR.IsAdmin) { Write-Host 'Sem Administrador: exclusões, Secure Boot e BitLocker ficarão indisponíveis.' -ForegroundColor Yellow }
    $confirm = Read-Host 'Deseja executar? (S/N)'
    if ($confirm -notmatch '^(S|s)') { Write-IRLog -Message 'Investigação de postura cancelada pelo operador.'; return }
    $days = Read-IRPositiveInt -Prompt 'Janela para eventos do Defender (dias)' -Default 30 -Maximum 180

    Invoke-IRDefenderStatus
    Invoke-IRDefenderDetections
    Invoke-IRDefenderPreferences
    Invoke-IRDefenderEvents -Days $days
    Invoke-IRSecurityConfiguration
    Write-IRLog -Message 'Investigação de postura Sprint 7 concluída.' -Level SUCCESS
}


<#
===============================================================================
SPRINT 8 — TIMELINE CONSOLIDADA, MANIFESTO DE HASHES E PACOTE DE EVIDÊNCIAS
===============================================================================
Objetivo: fechar a investigação.
  1. Timeline: junta, em ordem cronológica, os horários já coletados pelas Sprints 1–7
     (processos, Prefetch, arquivos, eventos, tarefas, Startup, Defender).
  2. Manifesto: SHA256 de todos os arquivos do workspace, para provar integridade depois.
  3. Pacote: relatório final + timeline + manifesto + .zip com hash próprio (.sha256.txt).

A timeline só usa o que já foi coletado na sessão: execute antes os módulos de interesse.
Nada é coletado do endpoint nesta sprint, exceto a leitura dos próprios arquivos do workspace.
#>

<#
.FUNÇÃO: Read-IRJsonFile
.OBJETIVO: Ler um JSON do workspace e devolver sempre um array.
.COMO FUNCIONA: Lê o texto em UTF-8; arquivo vazio vira array vazio; ConvertFrom-Json;
@() garante array mesmo com um único objeto. Erros de leitura são registrados e viram array vazio.
#>
function Read-IRJsonFile {
    param([string]$FullPath)
    try {
        $raw = Get-Content -LiteralPath $FullPath -Raw -Encoding UTF8 -ErrorAction Stop
        if ([string]::IsNullOrWhiteSpace($raw)) { return @() }
        $parsed = $raw | ConvertFrom-Json -ErrorAction Stop
        return @($parsed | ForEach-Object { $_ })
    }
    catch {
        Write-IRLog -Message ("Não foi possível ler {0}: {1}" -f $FullPath, $_.Exception.Message) -Level WARN
        return @()
    }
}

<#
.FUNÇÃO: Invoke-IRBuildTimeline
.OBJETIVO: Montar a timeline consolidada a partir dos artefatos do workspace.
.COMO FUNCIONA: Uma tabela de fontes define, para cada artefato: arquivo (aceita curinga no
nome), quais campos de data usar e como resumir a linha. Cada data válida vira um evento
(Timestamp, Source, Field, Summary, Artifact). Datas são normalizadas por ConvertTo-IRIsoDate.
Opcionalmente filtra os últimos N dias. Exporta Timeline\Timeline.json/.csv.
.COMO LER: Procure agrupamentos — ex.: arquivo baixado (MotW) -> Prefetch -> processo ->
serviço instalado -> detecção do Defender, em poucos minutos, conta uma história.
.LIMITAÇÃO: Timestamps de arquivo podem ser manipulados (timestomping); horários de
processos mostram só o que estava em execução no momento da coleta.
#>
function Invoke-IRBuildTimeline {
    Write-Host ''
    Write-Host 'SPRINT 8 — TIMELINE CONSOLIDADA' -ForegroundColor Cyan
    $daysRaw = Read-Host 'Limitar aos últimos N dias? (ENTER = sem limite)'
    $cutoff = $null
    if ($daysRaw -match '^\d{1,4}$' -and [int]$daysRaw -gt 0) { $cutoff = (Get-Date).AddDays(-[int]$daysRaw) }

    $P = { param($o, $n) [string](Get-IRPropValue -InputObject $o -Name $n) }
    $sources = @(
        @{ File='Processes\ProcessAnalysis.json'; Source='Process'; Fields=@('CreationDate'); Summary={ param($o) 'Processo iniciado: {0} (PID {1}) {2}' -f (& $P $o 'ProcessName'), (& $P $o 'ProcessId'), (& $P $o 'CommandLine') } },
        @{ File='Processes\RunningProcesses.json'; Source='Process'; SkipIf='Processes\ProcessAnalysis.json'; Fields=@('CreationDate'); Summary={ param($o) 'Processo iniciado: {0} (PID {1}) {2}' -f (& $P $o 'ProcessName'), (& $P $o 'ProcessId'), (& $P $o 'CommandLine') } },
        @{ File='Processes\RecentPrefetch.json'; Source='Prefetch'; Fields=@('LastWriteTime'); Summary={ param($o) 'Prefetch atualizado: {0}' -f (& $P $o 'Name') } },
        @{ File='Files\RecentFiles.json'; Source='File'; Fields=@('CreationTime','LastWriteTime'); Summary={ param($o) 'Arquivo: {0}' -f (& $P $o 'FullName') } },
        @{ File='Files\RecentShortcuts.json'; Source='RecentShortcut'; Fields=@('LastWriteTime'); Summary={ param($o) 'Atalho recente: {0}' -f (& $P $o 'Name') } },
        @{ File='Files\FileInventory_*.json'; Source='FileInventory'; Exclude='_Summary'; Fields=@('CreationTime','LastWriteTime'); Summary={ param($o) 'Arquivo: {0} [{1}] {2}' -f (& $P $o 'FullName'), (& $P $o 'Attention'), (& $P $o 'StrongFlags') } },
        @{ File='Events\RecentMsiInstallations.json'; Source='EventLog'; Fields=@('TimeCreated'); Summary={ param($o) 'Instalação MSI (11707)' } },
        @{ File='Events\PowerShellScriptBlocks.json'; Source='EventLog'; Fields=@('TimeCreated'); Summary={ param($o) $m = & $P $o 'Message'; 'PowerShell 4104: {0}' -f $(if ($m.Length -gt 200) { $m.Substring(0,200) } else { $m }) } },
        @{ File='Events\Sprint6_EventInvestigation.json'; Source='EventLog'; Fields=@('TimeCreated'); Summary={ param($o) '{0} {1}: {2} {3} {4} {5}' -f (& $P $o 'LogName'), (& $P $o 'EventId'), (& $P $o 'Label'), (& $P $o 'User'), (& $P $o 'SourceAddress'), (& $P $o 'ServiceOrTask') } },
        @{ File='Persistence\ScheduledTasks.json'; Source='ScheduledTask'; Fields=@('LastRunTime'); Summary={ param($o) 'Tarefa executada: {0}{1} -> {2}' -f (& $P $o 'TaskPath'), (& $P $o 'TaskName'), (& $P $o 'Actions') } },
        @{ File='Persistence\StartupFolders.json'; Source='StartupFolder'; Fields=@('Created','Modified'); Summary={ param($o) 'Item na pasta Startup: {0}' -f (& $P $o 'FullPath') } },
        @{ File='Defender\ThreatDetections.json'; Source='Defender'; Fields=@('InitialDetectionTime','RemediationTime'); Summary={ param($o) 'Detecção do Defender: {0} em {1}' -f (& $P $o 'ThreatName'), (& $P $o 'Resources') } },
        @{ File='Defender\DefenderEvents.json'; Source='Defender'; Fields=@('TimeCreated'); Summary={ param($o) 'Evento Defender {0}: {1}' -f (& $P $o 'EventId'), (& $P $o 'ProcessOrImage') } },
        @{ File='Evidence\EvidenceManifest.json'; Source='Evidence'; Fields=@('PreservedAt'); Summary={ param($o) 'Evidência preservada {0}: {1}' -f (& $P $o 'EvidenceId'), (& $P $o 'OriginalPath') } }
    )

    $events = New-Object System.Collections.Generic.List[object]
    $used = New-Object System.Collections.Generic.List[string]
    foreach ($s in $sources) {
        if ($s.ContainsKey('SkipIf') -and (Test-Path -LiteralPath (Join-Path $script:IR.IncidentPath $s.SkipIf))) { continue }
        $dir = Join-Path $script:IR.IncidentPath (Split-Path $s.File -Parent)
        $leaf = Split-Path $s.File -Leaf
        if (!(Test-Path -LiteralPath $dir)) { continue }
        $files = @(Get-ChildItem -LiteralPath $dir -Filter $leaf -File -ErrorAction SilentlyContinue)
        if ($s.ContainsKey('Exclude')) { $files = @($files | Where-Object { $_.Name -notlike ('*{0}*' -f $s.Exclude) }) }

        foreach ($file in $files) {
            $relative = $file.FullName.Substring($script:IR.IncidentPath.TrimEnd('\').Length + 1)
            $used.Add($relative)
            foreach ($obj in (Read-IRJsonFile -FullPath $file.FullName)) {
                foreach ($field in $s.Fields) {
                    $iso = ConvertTo-IRIsoDate -Value (Get-IRPropValue -InputObject $obj -Name $field)
                    if ($null -eq $iso) { continue }
                    $dt = [datetime]::Parse($iso, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind)
                    if ($null -ne $cutoff -and $dt -lt $cutoff) { continue }
                    $summary = ''
                    try { $summary = [string](& $s.Summary $obj) } catch { $summary = '(resumo indisponível)' }
                    $summary = ($summary -replace '\s+', ' ').Trim()
                    if ($summary.Length -gt 500) { $summary = $summary.Substring(0, 500) + '...' }
                    $events.Add([PSCustomObject]@{ Timestamp = $iso; SortKey = $dt; Source = $s.Source; Field = $field; Summary = $summary; Artifact = $relative })
                }
            }
        }
    }

    $timeline = @($events.ToArray() | Sort-Object SortKey | Select-Object Timestamp, Source, Field, Summary, Artifact)
    Save-IRObject -InputObject $timeline -RelativePath 'Timeline\Timeline.json' -Format json | Out-Null
    Save-IRObject -InputObject $timeline -RelativePath 'Timeline\Timeline.csv' -Format csv | Out-Null

    Write-Host ("Eventos na timeline: {0} | Artefatos usados: {1}" -f $timeline.Count, $used.Count) -ForegroundColor Cyan
    if ($used.Count -eq 0) { Write-Host 'Nenhum artefato encontrado: execute antes os módulos de coleta.' -ForegroundColor Yellow }
    Write-Host 'Últimos 40 eventos:' -ForegroundColor Cyan
    Show-IRTable -Items @($timeline | Select-Object -Last 40 | Select-Object Timestamp, Source, Summary) -EmptyMessage 'Timeline vazia.'
    Add-IRFinding -Module 'Timeline' -Category 'ConsolidatedTimeline' -Description ("Timeline com {0} eventos a partir de {1} artefatos. Timestamps de arquivo podem ser manipulados." -f $timeline.Count, $used.Count) -Risk Informational -Evidence 'Timeline\Timeline.json' -Status Collected | Out-Null
}

<#
.FUNÇÃO: Invoke-IRWorkspaceHashManifest
.OBJETIVO: Calcular SHA256 de todos os arquivos do workspace do incidente.
.COMO FUNCIONA: Percorre a pasta do incidente (exceto o próprio manifesto), calcula hash com
Get-IRSha256 e grava Reports\WorkspaceHashManifest.json/.csv.
.POR QUE: Permite provar depois que nenhum artefato foi alterado após a coleta.
.LIMITAÇÃO: O log (Logs\IR_Toolkit.log) continua recebendo linhas depois do manifesto, então
o hash dele muda — é esperado. A referência final de integridade é o hash do .zip.
#>
function Invoke-IRWorkspaceHashManifest {
    Write-IRLog -Message 'Calculando manifesto de hashes do workspace...'
    $base = $script:IR.IncidentPath.TrimEnd('\')
    $files = @(Get-ChildItem -LiteralPath $base -Recurse -File -Force -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -notlike 'WorkspaceHashManifest.*' })
    $rows = foreach ($f in $files) {
        $hash = $null
        $status = 'OK'
        try { $hash = Get-IRSha256 -Path $f.FullName } catch { $status = ('Error: {0}' -f $_.Exception.Message) }
        [PSCustomObject]@{
            RelativePath  = $f.FullName.Substring($base.Length + 1)
            LengthBytes   = [int64]$f.Length
            LastWriteTime = $f.LastWriteTime.ToString('o')
            SHA256        = $hash
            Status        = $status
        }
    }
    $rows = @($rows)
    Save-IRObject -InputObject $rows -RelativePath 'Reports\WorkspaceHashManifest.json' -Format json | Out-Null
    Save-IRObject -InputObject $rows -RelativePath 'Reports\WorkspaceHashManifest.csv' -Format csv | Out-Null
    $errors = @($rows | Where-Object { $_.Status -ne 'OK' })
    Write-Host ("Arquivos no manifesto: {0} | Erros: {1}" -f $rows.Count, $errors.Count) -ForegroundColor Cyan
    if ($errors.Count -gt 0) { Write-Host 'Erros costumam ser cópias preservadas removidas pelo antivírus.' -ForegroundColor Yellow; Show-IRTable -Items $errors }
    Add-IRFinding -Module 'Evidence' -Category 'WorkspaceHashManifest' -Description ("Manifesto SHA256 do workspace: {0} arquivos, {1} erros." -f $rows.Count, $errors.Count) -Risk Informational -Evidence 'Reports\WorkspaceHashManifest.json' -Status Collected | Out-Null
}

<#
.FUNÇÃO: Invoke-IREvidencePackage
.OBJETIVO: Gerar o pacote final de evidências (.zip) com hash próprio.
.COMO FUNCIONA: Confere espaço livre (tamanho do workspace + 1 GB de margem), pede
confirmação, compacta a pasta do incidente com Compress-Archive em
<pasta-base>\<IncidentId>_package_<hora>.zip, calcula o SHA256 do .zip e grava ao lado o
arquivo .zip.sha256.txt. Nunca sobrescreve um pacote existente (nome com horário).
.POR QUE FORA DA PASTA: o .zip não pode estar dentro da pasta que está sendo compactada.
.LIMITAÇÃO: Compress-Archive do Windows PowerShell 5.1 não aceita arquivos acima de 2 GB.
Se houver cópias preservadas de malware, o antivírus pode bloquear o .zip — nesse caso,
copie a pasta do incidente por um meio aprovado pela equipe de segurança.
#>
function Invoke-IREvidencePackage {
    $base = $script:IR.IncidentPath.TrimEnd('\')
    $parent = Split-Path -Parent $base
    $size = [int64]((Get-ChildItem -LiteralPath $base -Recurse -File -Force -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum).Sum)
    $free = Get-IRFreeSpaceBytes -Path $parent
    Write-Host ("Workspace: {0:N1} MB | Espaço livre: {1}" -f ($size / 1MB), $(if ($free -ge 0) { '{0:N1} GB' -f ($free / 1GB) } else { 'desconhecido' })) -ForegroundColor Cyan
    if ($free -ge 0 -and ($size + [int64]1GB) -gt $free) {
        Write-IRLog -Message 'Espaço insuficiente para gerar o pacote (margem de 1 GB).' -Level ERROR
        return
    }
    Write-Host 'O pacote pode conter dados pessoais do usuário e cópias de arquivos suspeitos. Trate como confidencial.' -ForegroundColor Yellow
    $confirm = Read-Host 'Gerar pacote .zip? (S/N)'
    if ($confirm -notmatch '^(S|s)') { Write-IRLog -Message 'Geração de pacote cancelada pelo operador.'; return }

    $zipPath = Join-Path $parent ('{0}_package_{1}.zip' -f $script:IR.IncidentId, (Get-Date -Format 'HHmmss'))
    try {
        Compress-Archive -LiteralPath $base -DestinationPath $zipPath -CompressionLevel Optimal -ErrorAction Stop
        $zipHash = Get-IRSha256 -Path $zipPath
        $hashFile = $zipPath + '.sha256.txt'
        Set-Content -LiteralPath $hashFile -Value ('{0}  {1}' -f $zipHash, (Split-Path $zipPath -Leaf)) -Encoding ASCII
        Write-IRLog -Message ("Pacote gerado: {0} | SHA256 {1}" -f $zipPath, $zipHash) -Level SUCCESS
        Add-IRFinding -Module 'Evidence' -Category 'EvidencePackage' -Description ("Pacote de evidências gerado: {0} (SHA256 {1})." -f (Split-Path $zipPath -Leaf), $zipHash) -Risk Informational -Evidence $zipPath -Status Collected | Out-Null
    }
    catch {
        Write-IRLog -Message ("Falha ao gerar pacote: {0}" -f $_.Exception.Message) -Level ERROR
    }
}

<#
.FUNÇÃO: Invoke-IRTimelineAndPackageMenu
.OBJETIVO: Submenu da Sprint 8 (opção 22 do menu principal).
.COMO FUNCIONA: [4] executa o fechamento completo na ordem correta: relatório -> timeline ->
manifesto -> pacote. A ordem importa: o manifesto precisa incluir relatório e timeline, e o
.zip precisa incluir o manifesto.
#>
function Invoke-IRTimelineAndPackageMenu {
    $inMenu = $true
    while ($inMenu) {
        Write-Host ''
        Write-Host 'SPRINT 8 — TIMELINE, MANIFESTO E PACOTE' -ForegroundColor Cyan
        Write-Host '  [1] Montar timeline consolidada'
        Write-Host '  [2] Gerar manifesto SHA256 do workspace'
        Write-Host '  [3] Gerar pacote .zip de evidências'
        Write-Host '  [4] Fechamento completo (relatório + timeline + manifesto + pacote)'
        Write-Host '  [0] Voltar'
        $c = Read-IRChoice -Prompt 'Opção'
        switch ($c) {
            '1' { Invoke-IRBuildTimeline; Pause-IR }
            '2' { Invoke-IRWorkspaceHashManifest; Pause-IR }
            '3' { Invoke-IREvidencePackage; Pause-IR }
            '4' {
                Export-IRSessionReport
                Invoke-IRBuildTimeline
                # Atualiza o relatório para incluir o finding da timeline antes do manifesto.
                Export-IRSessionReport
                Invoke-IRWorkspaceHashManifest
                Invoke-IREvidencePackage
                Pause-IR
            }
            '0' { $inMenu = $false }
            default { Write-Host 'Opção inválida.' -ForegroundColor Yellow }
        }
    }
}


# INTERFACE: menu interativo, confirmação da triagem e roteamento das opções.
# ------------------------------ USER INTERFACE ------------------------------

<#
.FUNÇÃO: Show-IRMainMenu
.OBJETIVO: Desenha o menu e o resumo da sessão para o operador.
.COMO FUNCIONA: Mostra incidente, endpoint, usuário, versão do PowerShell, elevação e caminho de evidências, além das opções disponíveis. Não executa coletas por si só; apenas apresenta a interface.
#>
function Show-IRMainMenu {
    Write-IRBanner
    Write-Host ("Incidente : {0}" -f $script:IR.IncidentId) -ForegroundColor Cyan
    Write-Host ("Endpoint  : {0}" -f $env:COMPUTERNAME)
    Write-Host ("Usuário   : {0}" -f [Security.Principal.WindowsIdentity]::GetCurrent().Name)
    Write-Host ("PowerShell: {0} ({1})" -f $PSVersionTable.PSVersion, $PSVersionTable.PSEdition)
    Write-Host ("Admin     : {0}" -f $script:IR.IsAdmin)
    Write-Host ("Workspace : {0}" -f $script:IR.IncidentPath) -ForegroundColor DarkGray
    Write-Host ''
    Write-Host '  [1]  Inventário do endpoint'
    Write-Host '  [2]  Processos em execução'
    Write-Host '  [3]  Assinaturas de executáveis em execução'
    Write-Host '  [4]  Arquivos recentes no perfil'
    Write-Host '  [5]  Atalhos recentes do usuário'
    Write-Host '  [6]  Prefetch recente'
    Write-Host '  [7]  Contas locais'
    Write-Host '  [8]  Instalações MSI recentes (evento 11707)'
    Write-Host '  [9]  Eventos do PowerShell'
    Write-Host ' [10]  Script Block Logging (evento 4104)'
    Write-Host ' [11]  Inventário de tarefas agendadas'
    Write-Host ' [12]  Executar triagem Sprint 1'
    Write-Host ' [13]  Visualizar achados da sessão'
    Write-Host ' [14]  Exportar relatório'
    Write-Host ' [15]  Abrir pasta do incidente'
    Write-Host ' [16]  Análise contextual de processos (Sprint 2)'
    Write-Host ' [17]  Investigação de rede (TCP, UDP, IP e DNS) — Sprint 3'
    Write-Host ' [18]  Investigação de persistência e inicialização — Sprint 4'
    Write-Host ' [19]  Evidências em arquivos (inventário, hash, preservação) — Sprint 5'
    Write-Host ' [20]  Investigação de logs de eventos — Sprint 6'
    Write-Host ' [21]  Defender e postura de segurança — Sprint 7'
    Write-Host ' [22]  Timeline, manifesto e pacote de evidências — Sprint 8'
    Write-Host ' [0]   Encerrar'
    Write-Host ''
}

<#
.FUNÇÃO: Invoke-IRQuickTriage
.OBJETIVO: Executa um conjunto predefinido de coletas não destrutivas.
.COMO FUNCIONA: Solicita confirmação e, se aceita, executa inventário, processos, contas locais, eventos MSI, eventos PowerShell, tarefas agendadas e estado das assinaturas. Finaliza mostrando findings. É uma triagem inicial, não uma análise completa; não executa todas as funções individuais nem declara o endpoint limpo.
#>
function Invoke-IRQuickTriage {
    Write-Host ''
    Write-Host 'A triagem executará coletas locais sem alterar a configuração do endpoint.' -ForegroundColor Yellow
    $confirm = Read-Host 'Continuar? (S/N)'
    if ($confirm -notmatch '^(S|s)') { return }

    Invoke-IRSystemInfo
    Invoke-IRRunningProcesses
    Invoke-IRLocalUsers
    Invoke-IRRecentMsiInstallations
    Invoke-IRPowerShellEvents
    Invoke-IRScheduledTasks
    Invoke-IRUnsignedRunningFiles
    Write-IRLog -Message 'Triagem Sprint 1 concluída.' -Level SUCCESS
    Show-IRFindings
}

<#
.FUNÇÃO: Start-IRToolkit
.OBJETIVO: Controla o ciclo de vida da aplicação e despacha as opções do menu.
.COMO FUNCIONA: Inicializa o toolkit; se falhar, encerra. Enquanto running for true, redesenha menu, lê escolha e usa switch para chamar o módulo correspondente. try/catch por iteração registra falhas sem derrubar toda a sessão. Ao sair, salva findings e informa o caminho do workspace. A função não implementa contenção ou remediação.
#>
function Start-IRToolkit {
    if (!(Initialize-IRToolkit)) {
        Write-Host 'Não foi possível inicializar a IR Toolkit.' -ForegroundColor Red
        return
    }

    Write-IRLog -Message 'IR Toolkit pronta para uso.' -Level SUCCESS
    if (!$script:IR.IsAdmin) {
        Write-Host ''
        Write-Host 'ATENÇÃO: execute como Administrador para ampliar a cobertura de coleta.' -ForegroundColor Yellow
    }

    $running = $true
    while ($running) {
        Show-IRMainMenu
        $choice = Read-IRChoice -Prompt 'Selecione uma opção'
        try {
            switch ($choice) {
                '1'  { Invoke-IRSystemInfo; Pause-IR }
                '2'  { Invoke-IRRunningProcesses; Pause-IR }
                '3'  { Invoke-IRUnsignedRunningFiles; Pause-IR }
                '4'  { Invoke-IRRecentFiles; Pause-IR }
                '5'  { Invoke-IRRecentShortcuts; Pause-IR }
                '6'  { Invoke-IRPrefetch; Pause-IR }
                '7'  { Invoke-IRLocalUsers; Pause-IR }
                '8'  { Invoke-IRRecentMsiInstallations; Pause-IR }
                '9'  { Invoke-IRPowerShellEvents; Pause-IR }
                '10' { Invoke-IRPowerShellScriptBlockEvents; Pause-IR }
                '11' { Invoke-IRScheduledTasks; Pause-IR }
                '12' { Invoke-IRQuickTriage; Pause-IR }
                '13' { Show-IRFindings; Pause-IR }
                '14' { Export-IRSessionReport; Pause-IR }
                '15' {
                    if (Get-Command Start-Process -ErrorAction SilentlyContinue) {
                        Start-Process explorer.exe -ArgumentList "`"$($script:IR.IncidentPath)`""
                    }
                    Pause-IR
                }
                '16' { Invoke-IRProcessAnalysis; Pause-IR }
                '17' { Invoke-IRNetworkInvestigation; Pause-IR }
                '18' { Invoke-IRPersistenceInvestigation; Pause-IR }
                # Opções 19 e 22 abrem submenus próprios (têm o seu próprio Pause-IR por ação).
                '19' { Invoke-IRFileEvidenceMenu }
                '20' { Invoke-IREventLogInvestigation; Pause-IR }
                '21' { Invoke-IRSecurityPostureInvestigation; Pause-IR }
                '22' { Invoke-IRTimelineAndPackageMenu }
                '0'  {
                    $running = $false
                    Write-IRLog -Message 'Encerramento solicitado pelo operador.'
                }
                default {
                    Write-Host 'Opção inválida.' -ForegroundColor Yellow
                    Start-Sleep -Seconds 1
                }
            }
        }
        catch {
            Write-IRLog -Message ("Erro não tratado na opção {0}: {1}" -f $choice, $_.Exception.Message) -Level ERROR
            Pause-IR
        }
    }

    try {
        Save-IRObject -InputObject @($script:IR.Findings) -RelativePath 'Evidence\Findings.json' -Format json | Out-Null
    } catch {}
    Write-Host ''
    Write-Host 'Investigação encerrada. Os arquivos coletados permanecem no diretório do incidente.' -ForegroundColor Green
    Write-Host $script:IR.IncidentPath -ForegroundColor Cyan
}

# PONTO DE ENTRADA: inicia a aplicação quando o arquivo é executado.
# ------------------------------ ENTRY POINT ---------------------------------

# A chamada abaixo é o ponto de entrada: ao executar o .ps1, o fluxo interativo começa.
Start-IRToolkit
