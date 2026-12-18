# VexorSec LeakScan

Scanner defensivo e local de segredos vazados, feito pela
[VexorSec](https://vexorsec.com.br). Ele procura chaves de API, tokens,
senhas e URLs de banco com senha nos seus arquivos e repositórios, e mostra
cada achado com uma porcentagem de confiança de ser real.

> ## ⚠️ Escopo e autorização
>
> Use **somente** nos seus próprios arquivos e repositórios, em ativos de
> cliente que autorizou a auditoria por escrito, ou em programa de bug bounty
> cujo escopo e safe harbor permitam esse teste. Não escaneie repositório de
> terceiro sem autorização. Se encontrar credencial de outra pessoa, não use,
> não teste login: avise o dono pelo canal responsável e apague o dado.
>
> O LeakScan roda 100% local, não envia nada para a rede e nunca exibe o
> segredo inteiro: só máscara + fingerprint (hash).

## Como funciona

- **56 regras** de detecção: AWS, GitHub, GitLab, Slack, Discord, Telegram,
  OpenAI, Anthropic, Groq, Google, Stripe, Mercado Pago, Shopify, Supabase,
  Vercel, Cloudflare, DigitalOcean, npm, PyPI, SendGrid, Resend, Twilio,
  Mailgun, Heroku, Linear, Notion, Airtable, Square, Hugging Face, Replicate,
  Doppler, Vault, Docker Hub, Sentry, Grafana, Postman, Mapbox, Facebook,
  chaves privadas PEM e age, JWT, URL de banco com senha, variáveis sensíveis
  de `.env`, WordPress, Azure, GCP, docker-compose/yaml e padrões genéricos
  de senha/API key.
- **Pré-filtro por string fixa:** a regex de cada regra só roda se a string
  característica dela existir no arquivo, então o scan fica rápido.
- **Contexto:** algumas regras exigem uma palavra de contexto numa janela de
  200 bytes ao redor do achado (ex.: token do Twilio só conta com "twilio"
  por perto), o que corta falso positivo.
- **Confiança ("likely real"):** cada achado recebe uma porcentagem a partir
  da severidade da regra, entropia do valor, caminho do arquivo
  (`.env`/prod/config sobe; teste/docs/exemplo desce), detecção de
  placeholder e histórico de falsos positivos que você marcou.
- **Correlação e dedupe:** o mesmo segredo em vários lugares sobe a
  confiança; o mesmo segredo na mesma linha vira um achado só, o da regra
  mais específica.
- **Piloto automático:** marcar um falso positivo ensina o scanner (palavras
  de contexto + taxa de FP por regra) e os próximos scans já descontam.
- **Relatórios:** HTML escuro estilo dashboard e exportação JSON, sempre com
  o segredo mascarado.

## Instalação

Requer Python 3.10 ou mais novo. Sem dependências externas.

```bash
git clone <url-do-repositorio>
cd vexorsec-leakscan
python3 scanner.py --version
```

Opcional, para ter os comandos `leakscan` e `leakscan-sources` no PATH:

```bash
pip install .
leakscan --version
```

## Uso local

```bash
# escanear uma pasta (ou um arquivo só)
python3 scanner.py scan ~/meu-projeto

# com relatórios
python3 scanner.py scan ~/meu-projeto \
  --html reports/report.html --json reports/report.json

# só achados com confiança de 65% para cima
python3 scanner.py scan ~/meu-projeto --min-confidence 65

# em CI: sai com código 2 se houver achado
python3 scanner.py scan . --fail-on-findings
```

A pasta `sample/` traz exemplos **seguros e obviamente fictícios** (sem
formato válido de credencial de nenhum provedor) para você ver a saída:

```bash
python3 scanner.py scan ./sample
```

## Uso com lista de alvos autorizados

Para auditar vários repositórios seus de uma vez, crie um `targets.txt` com
um alvo por linha (URL HTTPS/SSH de repositório Git ou caminho local) e rode
o `sources.py`. A flag `--i-have-authorization` é obrigatória: sem ela, o
programa recusa rodar.

```bash
cp targets.example.txt targets.txt   # edite com os SEUS alvos
python3 sources.py targets.txt --i-have-authorization \
  --html reports/report.html --json reports/report.json
```

Repositórios remotos são clonados de forma rasa (`--depth 1`) numa pasta
temporária e apagados ao final. Para rodar periodicamente, agende no cron
apontando para o mesmo `targets.txt`.

## Marcar falso positivo / confirmar achado

Cada achado mostra um fingerprint. Use-o para ensinar o scanner:

```bash
python3 scanner.py fp <fingerprint>        # é falso positivo
python3 scanner.py validate <fingerprint>  # é segredo real confirmado
python3 scanner.py stats                   # ver o estado aprendido
```

O estado fica em `.leakscan-state.json`, na pasta do projeto, e já está no
`.gitignore`: não commite esse arquivo nem a pasta `reports/`.

## Se achar um segredo real seu

1. Revogue/rotacione a chave no provedor **antes** de qualquer coisa.
2. Tire do código e use variável de ambiente ou secret manager.
3. Limpe o histórico do Git (ex.: `git filter-repo`): apagar o arquivo num
   commit novo não apaga o segredo dos commits antigos.
4. Confira logs e acessos do provedor no período em que a chave esteve exposta.

## Testes

```bash
python3 -m unittest discover -s tests -v
```

Os valores com formato de credencial usados nos testes são montados por
concatenação em tempo de execução, de propósito: nenhum segredo plausível
fica escrito no repositório, para não disparar scanners de terceiros.

## Limites conhecidos

- É um scanner de **arquivos atuais**: não varre histórico do Git, issues,
  comentários nem artefatos de CI.
- Arquivos acima de 2 MB e binários comuns (imagem, PDF, zip, fontes) são
  ignorados; `node_modules`, `.git`, `dist`, `build` e afins também.
- Regex detecta formato, não validade: ele não testa se a chave funciona
  (e você também não deve testar credencial que não é sua).
- A porcentagem de confiança é uma heurística para priorizar revisão, não
  uma garantia. Revise os achados de baixa confiança antes de descartar.
- Sem interface web nesta versão: é linha de comando + relatório HTML.

## Roadmap

- **v2:** interface web local para revisar achados e marcar FP clicando.
- Varredura de histórico do Git e integração com a API do GitHub para listar
  os repositórios da sua conta/org automaticamente.
- Mais regras (meta de ~150) e sugestão automática de regra nova a partir de
  falsos negativos reportados.
- Agendamento por fonte e alerta quando um segredo novo aparecer.

## Licença

MIT. Veja o arquivo [LICENSE](LICENSE).
