# Reads that cost money

An agent on "read-only" can still run up a bill. These are the calls CloudLeash classifies as
`costly` (ask at every level unless you allow-list the rule id). Prices are US list prices at the
time of writing and vary by region: always check the linked pricing page.

## Azure

| Rule id | Call | Why it costs | Cheaper alternative |
|---|---|---|---|
| `az.loganalytics.query`, `azps.loganalytics.query`, `arm.loganalytics.query`, `azure.logs.query` | `az monitor log-analytics query`, `az monitor app-insights query`, `Invoke-AzOperationalInsightsQuery`, `api.loganalytics.io` | Analytics-tier tables are free to query, **Basic and Auxiliary tables are billed per GB scanned** for the whole time range of the query | Filter on `TimeGenerated` first, short ranges, query Analytics tables, `summarize` instead of raw rows |
| `az.loganalytics.searchjob` | `az monitor log-analytics workspace table search-job create` | Billed per GB scanned **plus** ingestion of the results table | A narrower KQL query |
| `az.loganalytics.restore` | `az monitor log-analytics workspace table restore create` | Billed per GB per day, 2 TB and 12 hour minimum | Search job on a short window |
| `mcp.costly` | Sentinel MCP / data lake KQL queries and jobs | Data lake query meter, per GB analyzed | Analytics tier for hot data |
| `az.storage.download`, `azcopy.download`, `storage.rest.download` | Blob/File downloads, `azcopy copy https://… ./` | Read transactions + data transfer out; archive tier needs paid rehydration | Inspect metadata (`show`, `list`) |
| `azure.ai.inference` | Calls to `*.openai.azure.com`, `*.services.ai.azure.com` | Billed per token | — |
| `azure.kusto.query` | `*.kusto.windows.net` | Runs on a billed cluster | — |
| `az.pricey-vm`, `az.pricey.create` | `az vm create --size Standard_N…/M…/H…`, Firewall, Bastion, VPN/ER gateways, App Gateway, SQL MI | Billed per hour from creation | Smaller SKU, dev/test SKU |

Free and preferred: `az graph query` (Azure Resource Graph), Cost Management `query`/`forecast`,
Consumption usage, Advisor, `list`/`show`.

Pricing: [Azure Monitor](https://azure.microsoft.com/pricing/details/monitor/),
[Log Analytics cost](https://learn.microsoft.com/azure/azure-monitor/logs/cost-logs),
[Microsoft Sentinel billing](https://learn.microsoft.com/azure/sentinel/billing).

## AWS

| Rule id | Call | Why it costs |
|---|---|---|
| `aws.ce` | `aws ce get-*` | Cost Explorer API: $0.01 per request; **each page of a paginated result is a request** |
| `aws.costly.logs` | `aws logs start-query` | Logs Insights: $0.005 per GB scanned |
| `aws.costly.logs` | `aws logs start-live-tail` | Live Tail: $0.01 per minute after 1,800 free minutes a month |
| `aws.costly.athena` | `aws athena start-query-execution` | $5 per TB scanned, 10 MB minimum per query |
| `aws.costly.cloudtrail` | `aws cloudtrail start-query` | CloudTrail Lake: per GB scanned |
| `aws.costly.cloudwatch` | `get-metric-data`, `get-metric-widget-image` | Per metric requested; not covered by the API free tier |
| `aws.costly.dynamodb` | `scan`, `query`, `execute-statement`, `batch-get-item` | Read capacity for every item read (whole table for a scan) |
| `aws.s3.download`, `aws.costly.s3api` | `s3 cp s3://… .`, `get-object`, `select-object-content` | GET requests + data transfer out / data scanned |
| `aws.glacier.restore` | `s3api restore-object`, `glacier initiate-job` | Retrieval fees (expedited is expensive) |
| `aws.costly.bedrock-runtime`, `aws.costly.sagemaker-runtime`, `aws.ai.*` | `invoke-model`, `converse`, `invoke-endpoint`, Comprehend/Rekognition/Textract/Translate/Polly | Per token / unit / page / character |
| `aws.pricey-compute` | `run-instances` with GPU / `*.metal` / ≥12xlarge types, or > 10 instances | $3–$100+ per instance-hour |

Free and preferred: `describe-*`, `list-*`, `get-*` metadata, `cloudtrail lookup-events`,
`pricing get-products`, Cost and Usage Reports already delivered to S3 (but querying them with Athena
is billed).

Pricing: [CloudWatch](https://aws.amazon.com/cloudwatch/pricing/),
[Cost Explorer](https://aws.amazon.com/aws-cost-management/aws-cost-explorer/pricing/),
[Athena](https://aws.amazon.com/athena/pricing/).

## Spend (commitments)

Denied up to `operator`, ask at `breakglass`: reservations (`ec2 purchase-*`, `az reservations …
purchase`), Savings Plans, domain registration, `aws shield create-subscription` (Shield Advanced:
$3,000/month with a 1-year commitment), `az network ddos-protection create` (DDoS Network Protection:
about $2,944/month), capacity reservations, Outposts orders.
