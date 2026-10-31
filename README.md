# Bradesco Scanner PC — Final Edition

Aplicativo desktop Windows x64 para **triagem forense local, somente leitura** em auditorias autorizadas de ScreenShare. Interface WPF em preto/vermelho, motor de varredura assíncrono, evidências em tabela filtrável e exportação JSON/CSV/HTML.

> **Importante:** esta é uma primeira implementação executável, não um produto forense certificado. Um alerta indica algo a conferir, **não** comprova cheat, injeção ou bypass. Nenhum scanner garante ausência de falsos positivos.

## Como compilar e obter o EXE

1. Use **Windows 10/11 x64** com SDK .NET 8 e Git.
2. Abra PowerShell na pasta deste projeto.
3. Compile:

   ```powershell
   dotnet restore .\src\BradescoScanner\BradescoScanner.csproj
   dotnet publish .\src\BradescoScanner\BradescoScanner.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true -o .\dist
   ```

4. Execute `dist\BradescoScanner.exe`, aprove a elevação UAC e use o código local `5653`.
5. **Rápido** examina serviços/EventLog, histórico BAM/UserAssist/Prefetch/MuiCache, pastas principais, processos-alvo e FastFlags. **Completo** acrescenta USN Journal, mais arquivos/memória, USB, WMI, Defender, firewall e rede.
6. Clique em **EXPORTAR**. Os arquivos de relatório ficam em `%USERPROFILE%\Documents\BradescoScanner\auditorias` (ou na pasta Documentos redirecionada pelo Windows).

### Publicar no GitHub e gerar releases automáticos

Na pasta extraída deste projeto, execute:

```powershell
gh auth login
.\deploy-github.ps1
```

O script verifica `git`/`gh`, cria por padrão um repositório **privado** `Bradesco-Scanner-PC` na conta autenticada se não existir remoto `origin`, e envia o código. O workflow `.github/workflows/build-release.yml` compila no `windows-2022` a cada push; o ZIP compilado fica na aba **Actions → Artifacts**. Ao enviar uma tag `v*`, publica também o ZIP na aba **Releases**.

Para personalizar o nome do repositório: `.\deploy-github.ps1 -Repository Outro-Nome`. Para publicar como público, use `-Public` conscientemente.

O `deploy-github.ps1` **publica a árvore de arquivos deste pacote**, não baixa nem gera novos fontes por conta própria. Revise os arquivos antes de executar. O GitHub Actions gerará o EXE em Windows; este repositório não contém binários compilados.

## Estrutura

```text
Bradesco-Scanner-PC/
├── .github/workflows/build-release.yml
├── deploy-github.ps1
├── README.md
├── src/BradescoScanner/
│   ├── App.xaml(.cs), LoginWindow.xaml(.cs), MainWindow.xaml(.cs)
│   ├── app.manifest, BradescoScanner.csproj
│   ├── Models/          # Finding, Severity, ScanReport
│   ├── Engine/          # Agendamento concorrente, contexto e módulos
│   │   └── Modules/     # Eventos, registro, arquivos, RAM, USN, rede, USB, flags
│   ├── Native/          # P/Invoke de WinVerifyTrust, VirtualQueryEx, DeviceIoControl
│   └── Reports/         # Gerador JSON, CSV, HTML
└── .gitignore
```

## Cobertura implementada

| Área | O que a versão faz |
| --- | --- |
| Serviços e eventos | Estados de EventLog, SysMain, DPS, PcaSvc, DiagTrack; IDs 1102, 104, 4688, 4103, 4104, varredura reversa limitada à janela de 24h; leitura de `ConsoleHost_history.txt` sem timestamps por linha. |
| Memória | `OpenProcess`, `VirtualQueryEx`, `ReadProcessMemory`; busca ASCII/UTF-16 por Boyer–Moore–Horspool em processos de jogos selecionados, com teto de leitura e análise de regiões privadas executáveis. |
| NTFS USN | `FSCTL_QUERY_USN_JOURNAL`, `FSCTL_READ_USN_JOURNAL`, parser `USN_RECORD_V2`; exclusões/renomeações de nomes `.pf/.exe/.dll/.log`, últimos registros pesquisados. Compara `JournalId` **entre scans desta sessão**. |
| Histórico | BAM com FILETIME, UserAssist ROT13 com FILETIME se compatível, Prefetch por nome e modificação, MuiCache. |
| Arquivos | Pesquisa limitada nas pastas do usuário, identificação MZ/ZIP disfarçados, RTLO, datas no futuro, amostras de entropia; SHA-256 de arquivos selecionados. |
| Assinatura | `WinVerifyTrust` em modo offline, com política de cache; resultados Microsoft/Discord válidos com assunto identificável não são marcados pelas regras de nome/entropia. |
| Flags | Inspeciona `ClientAppSettings.json` dos launchers conhecidos e compara mudanças de configuração **entre scans**. |
| USB e macro | Nomes de ferramentas nos artefatos; USBSTOR e unidades USB conectadas via WMI. |
| Rede | Hosts, proxy/PAC, regras do Firewall, exclusões Defender, `CommandLineEventConsumer` da WMI. |
| Kernel e drivers | Inventário de serviços de driver via WMI e indicação de `testsigning`/`nointegritychecks` via BCD; não é detector confiável de BYOVD. |
| Ferramentas externas | Identifica e calcula SHA-256 de executáveis opcionais presentes em `tools/`. Não executa binários de origem desconhecida automaticamente. |
| Relatório | JSON bruto estruturado, CSV escapado e HTML com busca local e escape de evidência. |

## Limitações declaradas

- **Não implementa** confirmação de process hollowing, detecção de threads suspensas em `svchost`, enumeração de start address de threads, inspeção nativa profunda do kernel, detecção de BYOVD ou varredura binária de seções PE.
- **Não implementa** monitor contínuo a cada 2 s, identificação confiável de `uninject`, reconstrução integral de caminhos USN, parsing nativo completo de Amcache/ShimCache, SRUM ou dados de exclusão de registros, leitura de ADS/Zone.Identifier, nem suporte integrado ao índice Everything. Ausência desses achados **não** significa que a técnica foi descartada.
- Eventos do Windows dependem de política de auditoria e retenção prévia. Registros que não existem não podem ser reconstruídos só pelo scanner.
- O modo completo limita arquivos indexados (40.000), regiões/memória lidas e batches USN para evitar varreduras intermináveis; há possibilidade de omissões.
- A entropia é calculada em amostra, não comprova packer; nome de executável ou macro não comprova uso indevido.
- Verificação Authenticode sem rede pode ser inconclusiva para cadeias não armazenadas no cache; ela não substitui reputação/allowlist contextual.
- O código `5653` é **uma trava visual**, não autenticação segura: o hash fica dentro do aplicativo, e quem controla a máquina pode estudar o programa. Para controle real de acesso, seria necessário serviço de autenticação e autorização.
- Leitura de memória de programas protegidos pode ser negada pelo Windows/anticheat; nenhuma proteção é contornada. Não execute em máquina de terceiros sem autorização.
- Ferramentas `*.exe` enviadas como referência **não foram redistribuídas nem executadas automaticamente**. Para uso externo, prefira fontes oficiais e operação manual.

## Segurança e privacidade

O programa **não instala serviço, driver, injetor ou gancho**, não altera configurações do Windows, não apaga logs, não desativa anticheat, não envia relatórios/webhooks e não coleta conteúdo íntegro da RAM para os relatórios — apenas nomes de padrões, endereços e indicadores limitados. A exportação é acionada pelo usuário. Como caminhos locais podem conter nomes de usuários, trate relatórios como dados sensíveis.

## Como validar em um Windows de testes

1. `dotnet build -c Release` deve terminar sem erros.
2. Login: senha incorreta rejeitada, bloqueio após cinco falhas, `5653` aceita.
3. Scan rápido com e sem processos de jogos; confira que a UI responde e o cancelamento funciona.
4. Execute scan completo como administrador em NTFS; teste volume sem USN e erros de permissão.
5. Crie uma amostra **inofensiva** `.txt` iniciando com `MZ` e confira que é alerta para revisão; remova-a depois.
6. Altere um `ClientAppSettings.json` de teste entre duas varreduras e confira a comparação, sem interpretar como uninject em RAM.
7. Exporte e abra HTML/CSV/JSON; confira texto com caracteres especiais e caminhos com espaços.

Desenvolvimento e investigação devem ocorrer com consentimento informado, especialmente em ScreenShare.
