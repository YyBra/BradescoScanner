# Bradesco Scanner PC — Final Edition 2.2

Aplicativo desktop Windows x64 para **triagem forense local, somente leitura** em auditorias autorizadas de ScreenShare. Interface WPF em preto/vermelho, motor de varredura assíncrono, evidências em tabela filtrável e exportação JSON/CSV/HTML.

> **Importante:** aplicativo de triagem forense experimental, não um produto certificado. Um alerta indica algo a conferir, **não** comprova cheat, injeção ou bypass. Nenhum scanner garante ausência de falsos positivos.

## O que mudou na 2.0

- Interface WPF redesenhada: painéis com cantos arredondados, ações claras, estados de varredura, tabela virtualizada e **inspetor de evidências** com fonte, horário, descrição, caminho e SHA-256.
- **Correlações conservadoras** entre fontes de arquivo, execução e memória: só correlaciona nomes encontrados em pelo menos duas fontes distintas. Não presume identidade de arquivos nem autoria.
- Análise de **ADS do NTFS e Zone.Identifier** em arquivos relevantes, mostrando domínio de origem sem incluir a URL inteira.
- Inspeção de seções **PE** com nomes típicos de packers e estimativa de entropia; sem declarar crypter por entropia isolada.
- Leitura de eventos **1116, 1117, 5001 e 5007 do Microsoft Defender**, com janela de 24 horas e classificação contextual.
- Novos indicadores de execução no **PCA Compatibility Assistant**, configuração de Prefetch e inventário de módulos carregados em processos-alvo.
- Regras comunitárias locais opcionais, com correspondência textual e sem executar scripts.

## Como compilar e obter o EXE

1. Use **Windows 10/11 x64** com SDK .NET 8 e Git.
2. Abra PowerShell na pasta deste projeto.
3. Compile:

   ```powershell
   dotnet restore .\src\BradescoScanner\BradescoScanner.csproj
   dotnet publish .\src\BradescoScanner\BradescoScanner.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true -o .\dist
   ```

4. Execute `dist\BradescoScanner.exe`, aprove a elevação UAC e use o código local `5653`.
5. **Rápido** examina serviços/EventLog, eventos Defender, histórico BAM/UserAssist/Prefetch/MuiCache/PCA, pastas principais, processos-alvo e FastFlags. **Completo** acrescenta USN Journal, inspeção PE ampliada, USB, WMI, firewall e rede.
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
| Histórico | BAM com FILETIME, UserAssist ROT13 com FILETIME se compatível, Prefetch por nome/modificação, MuiCache e entradas de PCA. |
| Arquivos | Busca limitada, identificação MZ/ZIP disfarçados, RTLO, datas no futuro, ADS/Zone.Identifier em candidatos, entropia e seções PE; SHA-256 selecionado. |
| Assinatura | `WinVerifyTrust` em modo offline, com política de cache; resultados Microsoft/Discord válidos com assunto identificável não são marcados pelas regras de nome/entropia. |
| Flags | Inspeciona `ClientAppSettings.json` dos launchers conhecidos e compara mudanças de configuração **entre scans**. |
| USB e macro | Nomes de ferramentas nos artefatos; USBSTOR e unidades USB conectadas via WMI. |
| Rede | Hosts, proxy/PAC, regras do Firewall, exclusões Defender, `CommandLineEventConsumer` da WMI. |
| Kernel e drivers | Inventário de serviços de driver via WMI e indicação de `testsigning`/`nointegritychecks` via BCD; não é detector confiável de BYOVD. |
| Ferramentas externas | Identifica e calcula SHA-256 de executáveis opcionais presentes em `tools/`. Não executa binários de origem desconhecida automaticamente. |
| Eventos Defender | Detecções 1116/1117, proteção em tempo real desativada 5001 e mudança de configuração 5007. |
| Correlação | Cruza nomes de executáveis em duas ou mais fontes independentes para orientar a revisão. |
| Regras locais | Correspondências textuais opcionais em `%APPDATA%\BradescoScanner\rules.json`, máximo de 100 regras. |
| Relatório | JSON bruto estruturado, CSV escapado e HTML com busca local e escape de evidência. |

### Regras próprias de indicadores

Opcionalmente, crie `%APPDATA%\BradescoScanner\rules.json` com conteúdo semelhante a:

```json
[
  {"id": "EXEMPLO_COMUNIDADE", "keyword": "exemplo-loader"},
  {"id": "REVISAR_MACRO", "keyword": "macro-de-teste"}
]
```

As regras procuram correspondências nos registros já coletados, com limite de 100 regras e 8 achados por regra. Não executam scripts e não transformam correspondência em confirmação automática.

## Limitações declaradas

- **Não implementa** confirmação de process hollowing, detecção de threads suspensas em `svchost`, enumeração de start address de threads, inspeção profunda do kernel ou detecção de BYOVD. A análise de PE é limitada a cabeçalhos/seções e amostras de entropia.
- **Não implementa** monitor contínuo a cada 2 s, identificação confiável de `uninject`, reconstrução integral de caminhos USN, parsing completo de Amcache/ShimCache/SRUM, recuperação de arquivos apagados ou suporte ao índice Everything. Ausência desses achados **não** significa que a técnica foi descartada.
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


## Atualização 2.1

- Acrescenta coleta dos arquivos PCA de execução quando presentes, com timestamp e caminho, respeitando permissões do Windows.
- Examina scripts locais de modo estático e limitado, exigindo múltiplos indicadores antes de sinalizar revisão.
- Faz inventário de metadados recentes em LNK, JumpLists, WER e CrashDumps (não faz parsing interno desses formatos).
- Suporta cabeçalhos de registros NTFS USN v2 e v3, conforme documentação Microsoft, e amplia as razões de alterações a revisar.
- Não implementa captura oculta de tela, exportação sem consentimento, ou vereditos automáticos de trapaça.


## Versão 2.2: UI nativa e categorias

- Mantém o desenho funcional da v2, com pequenos arredondamentos, símbolo vetorial de olho no próprio WPF e uma linha animada discreta na barra de título (sem imagens geradas ou dados simulados).
- **ESCANEAR CATEGORIA** executa só os módulos associados à página atual. Na Visão geral, examina somente um conjunto rápido de fontes; em Processos e memória, somente processos/memória e FastFlags, e assim por diante.
- **ESCANEAR TUDO** executa todos os módulos, incluindo os mais demorados, independentemente da página aberta.
- Monitoramento de arquivo FastFlag registra **adições e remoções entre duas varreduras**, mas não atribui automaticamente causa a uma injeção em RAM.
- Leitura do USN Journal exibe renomeações e metadados de diretório quando esses registros estão disponíveis. Não reconstrói os caminhos e não presume intenção.


### Parecer técnico e Discord na interface (v2.2)

- Aba **Parecer técnico**: resumo local por regras, exibindo fontes e registros que precisam ser revisados; não utiliza IA remota nem envia dados do computador.
- Aba **Webhook**: abre uma janela para inserir a URL do webhook, revisar o envio e confirmar manualmente. Envia resumo em embed; só envia o arquivo JSON completo se a caixa de anexo for marcada. URL não é salva em disco.
- Não inclua webhooks privados ou senhas em commits públicos.
