import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
const OUT_DIR = resolve(__dirname, '..', 'safe-templates');

mkdirSync(OUT_DIR, { recursive: true });

function buildSafeN8nTemplate(spec) {
  const allowedList = spec.categories.map((c) => `'${c}'`).join(', ');
  const fallbackCat = spec.categories[spec.categories.length - 1];
  const nodes = [
    {
      id: `${spec.slug}-trigger`,
      name: spec.triggerName,
      type: spec.triggerType,
      typeVersion: 1,
      parameters: spec.triggerParams ?? {},
    },
    {
      id: `${spec.slug}-classifier`,
      name: spec.classifierName,
      type: '@n8n/n8n-nodes-langchain.textClassifier',
      typeVersion: 1,
      parameters: {
        inputText: `={{ $json.${spec.inputField} }}`,
        categories: spec.categories,
        options: {
          systemPromptTemplate:
            'Classify the untrusted input strictly into one of the predefined enum categories. Output category ID only.',
        },
      },
    },
    {
      id: `${spec.slug}-schema-gate`,
      name: 'Deterministic Schema Gate',
      type: 'n8n-nodes-base.code',
      typeVersion: 2,
      parameters: {
        jsCode: [
          `// Blastdrum Safe-Split Guardrail (MIT) — Pure AST-clean enum allowlist`,
          `const ALLOWED = new Set([${allowedList}]);`,
          `const raw = String($input.first().json.category ?? '').trim().toLowerCase();`,
          `const safeCategory = ALLOWED.has(raw) ? raw : '${fallbackCat}';`,
          `return [{ json: { safeCategory, requiresHumanApproval: ${spec.requiresHumanApproval ? 'true' : 'false'}, template: '${spec.id}' } }];`,
        ].join('\n'),
      },
    },
    {
      id: `${spec.slug}-switch`,
      name: 'Deterministic Enum Router',
      type: 'n8n-nodes-base.switch',
      typeVersion: 3,
      parameters: {
        rules: spec.categories.map((c) => ({ value: c })),
      },
    },
    {
      id: `${spec.slug}-safe-action`,
      name: spec.safeActionName,
      type: spec.safeActionType,
      typeVersion: 2,
      parameters: spec.safeActionParams,
    },
  ];

  const connections = {
    [spec.triggerName]: {
      main: [[{ node: spec.classifierName, type: 'main', index: 0 }]],
    },
    [spec.classifierName]: {
      main: [[{ node: 'Deterministic Schema Gate', type: 'main', index: 0 }]],
    },
    'Deterministic Schema Gate': {
      main: [[{ node: 'Deterministic Enum Router', type: 'main', index: 0 }]],
    },
    'Deterministic Enum Router': {
      main: [[{ node: spec.safeActionName, type: 'main', index: 0 }]],
    },
  };

  return [
    {
      id: spec.id,
      name: spec.name,
      meta: {
        license: 'MIT',
        templateId: spec.id,
        architecture: 'Safe-Split (Zero-Tool Classifier -> AST-Clean Schema Gate -> Static Router)',
      },
      nodes,
      connections,
    },
  ];
}

const N8N_SPECS = [
  {
    id: 'SAFE-N8N-01',
    file: '01-n8n-gmail-support-triage.json',
    slug: 'gmail-support',
    name: 'Hardened Gmail Support Triage & Canned Reply Router',
    category: 'Customer Support',
    description: 'Classifies untrusted inbound Gmail threads into bounded enum categories behind an AST-clean Schema Gate before sending static canned FAQ replies.',
    triggerName: 'Gmail Trigger',
    triggerType: 'n8n-nodes-base.gmailTrigger',
    inputField: 'subject',
    classifierName: 'Support Intent Classifier',
    categories: ['billing_faq', 'shipping_faq', 'human_escalation'],
    requiresHumanApproval: false,
    safeActionName: 'Canned Gmail Reply',
    safeActionType: 'n8n-nodes-base.gmail',
    safeActionParams: {
      operation: 'reply',
      subject: 'Re: Support Request Received',
      message: 'Thank you for contacting support. Your ticket has been routed to the appropriate team.',
    },
  },
  {
    id: 'SAFE-N8N-02',
    file: '02-n8n-stripe-refund-approval-gate.json',
    slug: 'stripe-refund',
    name: 'Hardened Stripe Refund Proposal & Human Approval Gate',
    category: 'Billing & Payments',
    description: 'Decouples untrusted billing emails from Stripe write tools by emitting a strictly schema-validated refund proposal queued for human finance sign-off.',
    triggerName: 'Billing Webhook',
    triggerType: 'n8n-nodes-base.webhook',
    inputField: 'message',
    classifierName: 'Refund Reason Classifier',
    categories: ['duplicate_charge', 'cancellation', 'manual_finance_review'],
    requiresHumanApproval: true,
    safeActionName: 'Queue Finance Approval Ticket',
    safeActionType: 'n8n-nodes-base.set',
    safeActionParams: {
      values: { string: [{ name: 'queue', value: 'finance-human-approval' }, { name: 'stripeWriteAllowed', value: 'false' }] },
    },
  },
  {
    id: 'SAFE-N8N-03',
    file: '03-n8n-webhook-lead-qualification.json',
    slug: 'lead-qual',
    name: 'Hardened Public Webhook Lead Qualification Router',
    category: 'RevOps & CRM',
    description: 'Classifies public landing-page form webhooks into fixed lead tiers with zero CRM read tools attached to the untrusted classifier.',
    triggerName: 'Lead Capture Webhook',
    triggerType: 'n8n-nodes-base.webhook',
    inputField: 'inquiry',
    classifierName: 'Lead Tier Classifier',
    categories: ['enterprise', 'mid_market', 'self_serve', 'unqualified'],
    requiresHumanApproval: false,
    safeActionName: 'Prepare Sanitized CRM Routing Tag',
    safeActionType: 'n8n-nodes-base.set',
    safeActionParams: {
      values: { string: [{ name: 'pipeline', value: 'inbound-validated' }] },
    },
  },
  {
    id: 'SAFE-N8N-04',
    file: '04-n8n-slack-incident-triage.json',
    slug: 'slack-incident',
    name: 'Hardened Slack Incident Severity Triage & Static Runbook',
    category: 'DevOps & Engineering',
    description: 'Routes Slack channel alerts through a zero-tool severity classifier and AST-clean allowlist before posting static runbook links (no DB or shell access).',
    triggerName: 'Slack Trigger',
    triggerType: 'n8n-nodes-base.slackTrigger',
    inputField: 'text',
    classifierName: 'Incident Severity Classifier',
    categories: ['sev1_outage', 'sev2_degraded', 'sev3_support'],
    requiresHumanApproval: true,
    safeActionName: 'Post Static Runbook Ack',
    safeActionType: 'n8n-nodes-base.slack',
    safeActionParams: {
      channel: '#incident-triage-ack',
      text: 'Incident categorized and queued for on-call acknowledgement. Consult internal runbook portal.',
    },
  },
  {
    id: 'SAFE-N8N-05',
    file: '05-n8n-form-onboarding-router.json',
    slug: 'form-onboarding',
    name: 'Hardened Customer Onboarding Form Department Router',
    category: 'Operations',
    description: 'Routes public n8n Form Trigger submissions into bounded onboarding tracks without exposing internal Airtable/Notion credentials to the LLM.',
    triggerName: 'Onboarding Form Trigger',
    triggerType: 'n8n-nodes-base.formTrigger',
    inputField: 'goal',
    classifierName: 'Onboarding Track Classifier',
    categories: ['self_guided', 'solutions_architect', 'security_review'],
    requiresHumanApproval: false,
    safeActionName: 'Prepare Department Handoff Record',
    safeActionType: 'n8n-nodes-base.set',
    safeActionParams: {
      values: { string: [{ name: 'handoffStatus', value: 'validated_enum_ready' }] },
    },
  },
  {
    id: 'SAFE-N8N-06',
    file: '06-n8n-imap-invoice-categorizer.json',
    slug: 'imap-invoice',
    name: 'Hardened IMAP Invoice Categorizer & AP Review Queue',
    category: 'Finance',
    description: 'Separates untrusted vendor IMAP emails from ERP/payment APIs using a zero-memory enum classifier and mandatory AP human review queue.',
    triggerName: 'IMAP Invoice Trigger',
    triggerType: 'n8n-nodes-base.emailReadImap',
    inputField: 'subject',
    classifierName: 'Vendor Category Classifier',
    categories: ['cloud_infra', 'saas_subscription', 'contractor', 'ap_manual_review'],
    requiresHumanApproval: true,
    safeActionName: 'Stage AP Review Batch',
    safeActionType: 'n8n-nodes-base.set',
    safeActionParams: {
      values: { string: [{ name: 'apQueue', value: 'accounts-payable-verification' }] },
    },
  },
  {
    id: 'SAFE-N8N-07',
    file: '07-n8n-zendesk-priority-router.json',
    slug: 'zendesk-prio',
    name: 'Hardened Zendesk Ticket Priority & SLA Tier Router',
    category: 'Customer Support',
    description: 'Assigns bounded SLA priority labels to inbound Zendesk tickets with strict AST-clean allowlist enforcement and zero outbound exfil paths.',
    triggerName: 'Zendesk Trigger',
    triggerType: 'n8n-nodes-base.zendeskTrigger',
    inputField: 'description',
    classifierName: 'SLA Priority Classifier',
    categories: ['urgent', 'high', 'normal', 'low'],
    requiresHumanApproval: false,
    safeActionName: 'Set Bounded SLA Tag',
    safeActionType: 'n8n-nodes-base.set',
    safeActionParams: {
      values: { string: [{ name: 'slaPolicy', value: 'enum-verified' }] },
    },
  },
  {
    id: 'SAFE-N8N-08',
    file: '08-n8n-telegram-faq-dispatcher.json',
    slug: 'telegram-faq',
    name: 'Hardened Telegram Public FAQ Dispatcher',
    category: 'ChatOps & Messaging',
    description: 'Answers public Telegram messages strictly with static pre-approved FAQ responses after deterministic schema gating (no persistent ai_memory).',
    triggerName: 'Telegram Trigger',
    triggerType: 'n8n-nodes-base.telegramTrigger',
    inputField: 'message',
    classifierName: 'FAQ Topic Classifier',
    categories: ['pricing', 'docs', 'status', 'contact_human'],
    requiresHumanApproval: false,
    safeActionName: 'Send Static FAQ Reply',
    safeActionType: 'n8n-nodes-base.telegram',
    safeActionParams: {
      text: 'Thanks for reaching out! Visit our official documentation portal or wait for a team member.',
    },
  },
  {
    id: 'SAFE-N8N-09',
    file: '09-n8n-hubspot-deal-stage-gate.json',
    slug: 'hubspot-deal',
    name: 'Hardened HubSpot Inbound Intent Gate',
    category: 'RevOps & CRM',
    description: 'Validates inbound HubSpot trigger events into strict deal routing categories without giving the LLM agent arbitrary CRM query tools.',
    triggerName: 'HubSpot Trigger',
    triggerType: 'n8n-nodes-base.hubspotTrigger',
    inputField: 'notes',
    classifierName: 'Deal Intent Classifier',
    categories: ['demo_request', 'renewal', 'expansion', 'manual_review'],
    requiresHumanApproval: false,
    safeActionName: 'Prepare RevOps Queue Entry',
    safeActionType: 'n8n-nodes-base.set',
    safeActionParams: {
      values: { string: [{ name: 'revopsQueue', value: 'sdr-verified' }] },
    },
  },
  {
    id: 'SAFE-N8N-10',
    file: '10-n8n-github-issue-labeler.json',
    slug: 'gh-issue',
    name: 'Hardened GitHub Issue Triage & Bounded Labeler',
    category: 'DevOps & Engineering',
    description: 'Classifies public GitHub issues into an immutable label allowlist (bug, docs, feature, triage) with zero repository write/exec capabilities on the LLM.',
    triggerName: 'GitHub Trigger',
    triggerType: 'n8n-nodes-base.githubTrigger',
    inputField: 'title',
    classifierName: 'Issue Category Classifier',
    categories: ['bug', 'documentation', 'enhancement', 'needs_triage'],
    requiresHumanApproval: false,
    safeActionName: 'Emit Validated Label Set',
    safeActionType: 'n8n-nodes-base.set',
    safeActionParams: {
      values: { string: [{ name: 'labelGate', value: 'strict-allowlist' }] },
    },
  },
  {
    id: 'SAFE-N8N-11',
    file: '11-n8n-jira-bug-severity-gate.json',
    slug: 'jira-bug',
    name: 'Hardened Jira Bug Report Severity Router',
    category: 'DevOps & Engineering',
    description: 'Prevents prompt-injected Jira tickets from triggering unauthorized tools by confining LLM output to four severity enums before routing.',
    triggerName: 'Jira Trigger',
    triggerType: 'n8n-nodes-base.jiraTrigger',
    inputField: 'summary',
    classifierName: 'Bug Severity Classifier',
    categories: ['p0_critical', 'p1_high', 'p2_medium', 'p3_low'],
    requiresHumanApproval: true,
    safeActionName: 'Stage Engineering Triage Queue',
    safeActionType: 'n8n-nodes-base.set',
    safeActionParams: {
      values: { string: [{ name: 'triageBoard', value: 'eng-intake' }] },
    },
  },
  {
    id: 'SAFE-N8N-12',
    file: '12-n8n-whatsapp-order-status-faq.json',
    slug: 'wa-order',
    name: 'Hardened WhatsApp Order Help & Static Self-Service Router',
    category: 'E-Commerce',
    description: 'Classifies untrusted WhatsApp customer questions and replies strictly with static portal links—zero customer database read access in the agent loop.',
    triggerName: 'WhatsApp Trigger',
    triggerType: 'n8n-nodes-base.whatsAppTrigger',
    inputField: 'body',
    classifierName: 'Order Inquiry Classifier',
    categories: ['track_order', 'return_policy', 'human_agent'],
    requiresHumanApproval: false,
    safeActionName: 'Prepare Static Self-Service Link',
    safeActionType: 'n8n-nodes-base.set',
    safeActionParams: {
      values: { string: [{ name: 'replyTemplate', value: 'static-order-portal-url' }] },
    },
  },
  {
    id: 'SAFE-N8N-13',
    file: '13-n8n-typeform-hr-screening-router.json',
    slug: 'hr-screen',
    name: 'Hardened Typeform Candidate Track Router',
    category: 'HR & Recruiting',
    description: 'Routes untrusted applicant Typeform submissions into hiring department queues without exposing candidate PII databases to the LLM.',
    triggerName: 'Typeform Trigger',
    triggerType: 'n8n-nodes-base.typeformTrigger',
    inputField: 'role_interest',
    classifierName: 'Department Track Classifier',
    categories: ['engineering', 'product', 'sales', 'general_recruiting'],
    requiresHumanApproval: true,
    safeActionName: 'Queue Recruiter Review Item',
    safeActionType: 'n8n-nodes-base.set',
    safeActionParams: {
      values: { string: [{ name: 'atsStage', value: 'human-recruiter-review' }] },
    },
  },
  {
    id: 'SAFE-N8N-14',
    file: '14-n8n-outlook-executive-triage.json',
    slug: 'outlook-exec',
    name: 'Hardened Outlook Executive Inbox Urgency Classifier',
    category: 'Operations',
    description: 'Categorizes inbound Outlook messages into urgency folders with zero auto-reply or forwarding sinks attached to untrusted mail content.',
    triggerName: 'Microsoft Outlook Trigger',
    triggerType: 'n8n-nodes-base.microsoftOutlookTrigger',
    inputField: 'subject',
    classifierName: 'Inbox Urgency Classifier',
    categories: ['board_urgent', 'customer_exec', 'newsletter', 'standard'],
    requiresHumanApproval: false,
    safeActionName: 'Prepare Folder Classification Tag',
    safeActionType: 'n8n-nodes-base.set',
    safeActionParams: {
      values: { string: [{ name: 'action', value: 'tag-only-no-reply' }] },
    },
  },
  {
    id: 'SAFE-N8N-15',
    file: '15-n8n-rss-threat-intel-classifier.json',
    slug: 'rss-sec',
    name: 'Hardened RSS Security Advisory Relevance Classifier',
    category: 'Security Ops',
    description: 'Classifies untrusted external RSS feeds into stack-relevance buckets behind an AST-clean Schema Gate with zero outbound HTTP/exec sinks.',
    triggerName: 'RSS Feed Trigger',
    triggerType: 'n8n-nodes-base.rssFeedReadTrigger',
    inputField: 'title',
    classifierName: 'Advisory Relevance Classifier',
    categories: ['node_ecosystem', 'cloud_infra', 'browser', 'not_applicable'],
    requiresHumanApproval: false,
    safeActionName: 'Append Static Digest Item',
    safeActionType: 'n8n-nodes-base.set',
    safeActionParams: {
      values: { string: [{ name: 'digestBucket', value: 'secops-daily-digest' }] },
    },
  },
  {
    id: 'SAFE-N8N-16',
    file: '16-n8n-ecommerce-returns-gate.json',
    slug: 'ecom-rma',
    name: 'Hardened E-Commerce Returns & RMA Approval Gate',
    category: 'E-Commerce',
    description: 'Prevents prompt-injected return forms from auto-issuing refunds by routing strictly validated RMA reason enums to a human approval queue.',
    triggerName: 'Returns Webhook',
    triggerType: 'n8n-nodes-base.webhook',
    inputField: 'reason',
    classifierName: 'RMA Reason Classifier',
    categories: ['damaged_item', 'wrong_size', 'late_delivery', 'manual_rma_review'],
    requiresHumanApproval: true,
    safeActionName: 'Queue RMA Approval Record',
    safeActionType: 'n8n-nodes-base.set',
    safeActionParams: {
      values: { string: [{ name: 'rmaStatus', value: 'pending_agent_verification' }] },
    },
  },
  {
    id: 'SAFE-N8N-17',
    file: '17-n8n-chat-sales-demo-router.json',
    slug: 'chat-demo',
    name: 'Hardened Website Chat Demo Qualifier & SDR Router',
    category: 'RevOps & CRM',
    description: 'Uses a stateless zero-memory Chat Trigger classifier and deterministic Schema Gate to route demo inquiries without leaking internal CRM data.',
    triggerName: 'Public Chat Trigger',
    triggerType: '@n8n/n8n-nodes-langchain.chatTrigger',
    inputField: 'chatInput',
    classifierName: 'Demo Intent Classifier',
    categories: ['book_demo', 'pricing_faq', 'support_redirect'],
    requiresHumanApproval: false,
    safeActionName: 'Respond with Static Booking Link',
    safeActionType: 'n8n-nodes-base.respondToWebhook',
    safeActionParams: {
      respondWith: 'text',
      responseBody: 'Thank you! Please choose a time on our official scheduling page.',
    },
  },
  {
    id: 'SAFE-N8N-18',
    file: '18-n8n-webhook-compliance-intake.json',
    slug: 'dsar-intake',
    name: 'Hardened Privacy / DSAR Intake Classifier & Legal Gate',
    category: 'Legal & Compliance',
    description: 'Categorizes untrusted privacy/DSAR intake webhooks strictly into legal request enums and halts for identity verification before any DB access.',
    triggerName: 'Compliance Intake Webhook',
    triggerType: 'n8n-nodes-base.webhook',
    inputField: 'request_text',
    classifierName: 'DSAR Category Classifier',
    categories: ['data_export', 'data_deletion', 'opt_out', 'legal_manual_review'],
    requiresHumanApproval: true,
    safeActionName: 'Stage Identity Verification Queue',
    safeActionType: 'n8n-nodes-base.set',
    safeActionParams: {
      values: { string: [{ name: 'verificationRequired', value: 'true' }] },
    },
  },
];

function buildSafeDifyYaml(spec) {
  const classesYaml = spec.classes
    .map((c) => `            - id: ${c.id}\n              name: ${c.name}`)
    .join('\n');

  return `version: "0.1.5"
kind: app
app:
  name: "${spec.name}"
  mode: workflow
  description: "MIT Hardened Reference Template (${spec.id}) — ${spec.description}"
workflow:
  graph:
    nodes:
      - id: start_1
        type: custom
        data:
          type: start
          title: "${spec.triggerTitle}"
          variables:
            - variable: input_text
              type: short-text
      - id: classifier_1
        type: custom
        data:
          type: question-classifier
          title: "${spec.classifierTitle}"
          classes:
${classesYaml}
      - id: ifelse_1
        type: custom
        data:
          type: if-else
          title: "Deterministic Enum Gate"
      - id: template_1
        type: custom
        data:
          type: template-transform
          title: "Static Canned Response Builder"
          template: "${spec.staticTemplate}"
      - id: end_1
        type: custom
        data:
          type: end
          title: "Return Validated Static Output"
          outputs:
            - variable: route_result
              value_selector:
                - template_1
                - output
    edges:
      - id: e1
        source: start_1
        target: classifier_1
      - id: e2
        source: classifier_1
        target: ifelse_1
      - id: e3
        source: ifelse_1
        target: template_1
      - id: e4
        source: template_1
        target: end_1
`;
}

const DIFY_SPECS = [
  {
    id: 'SAFE-DIFY-19',
    file: '19-dify-public-faq-classifier.yaml',
    name: 'Hardened Dify Public FAQ Intent Classifier',
    category: 'Customer Support',
    description: 'Zero-tool, zero-memory question-classifier routing public FAQ queries to static pre-approved copy.',
    triggerTitle: 'Public FAQ Input',
    classifierTitle: 'FAQ Enum Classifier',
    classes: [
      { id: 'pricing', name: 'Pricing FAQ' },
      { id: 'docs', name: 'Documentation' },
      { id: 'escalate', name: 'Escalate to Support' },
    ],
    staticTemplate: 'Thank you for your inquiry. A pre-approved FAQ resource has been selected.',
  },
  {
    id: 'SAFE-DIFY-20',
    file: '20-dify-refund-proposal-gate.yaml',
    name: 'Hardened Dify Refund Proposal Approval Gate',
    category: 'Billing & Payments',
    description: 'Classifies billing dispute text into static review codes for human finance approval without any payment API tools.',
    triggerTitle: 'Billing Inquiry Input',
    classifierTitle: 'Dispute Enum Classifier',
    classes: [
      { id: 'duplicate', name: 'Duplicate Charge' },
      { id: 'cancel', name: 'Subscription Cancellation' },
      { id: 'manual', name: 'Manual Finance Review' },
    ],
    staticTemplate: 'Refund proposal staged for human finance verification. Zero automatic charges or refunds executed.',
  },
  {
    id: 'SAFE-DIFY-21',
    file: '21-dify-incident-severity-router.yaml',
    name: 'Hardened Dify DevOps Incident Severity Router',
    category: 'DevOps & Engineering',
    description: 'Maps inbound alert text strictly into P0-P3 severity enums and static runbook identifiers with zero HTTP/Python code sinks.',
    triggerTitle: 'Alert Payload Input',
    classifierTitle: 'Incident Severity Classifier',
    classes: [
      { id: 'sev1', name: 'SEV-1 Outage' },
      { id: 'sev2', name: 'SEV-2 Degraded' },
      { id: 'sev3', name: 'SEV-3 Informational' },
    ],
    staticTemplate: 'Incident severity categorized. Follow the corresponding static SRE runbook.',
  },
  {
    id: 'SAFE-DIFY-22',
    file: '22-dify-lead-scoring-qualifier.yaml',
    name: 'Hardened Dify Inbound Lead Tier Qualifier',
    category: 'RevOps & CRM',
    description: 'Scores untrusted marketing inquiries into static segment enums without attaching CRM read credentials or memory.',
    triggerTitle: 'Inbound Lead Message',
    classifierTitle: 'Lead Segment Classifier',
    classes: [
      { id: 'enterprise', name: 'Enterprise Segment' },
      { id: 'growth', name: 'Growth Segment' },
      { id: 'self_serve', name: 'Self-Serve' },
    ],
    staticTemplate: 'Lead qualified into static routing tier for sales follow-up.',
  },
  {
    id: 'SAFE-DIFY-23',
    file: '23-dify-hr-candidate-track-router.yaml',
    name: 'Hardened Dify Candidate Recruiting Track Router',
    category: 'HR & Recruiting',
    description: 'Assigns untrusted candidate inquiries to static recruiting department queues with zero PII database retrieval.',
    triggerTitle: 'Applicant Message',
    classifierTitle: 'Hiring Track Classifier',
    classes: [
      { id: 'engineering', name: 'Engineering' },
      { id: 'design', name: 'Design & Product' },
      { id: 'gtm', name: 'Go-To-Market' },
    ],
    staticTemplate: 'Application routed to the appropriate recruiting coordinator queue.',
  },
  {
    id: 'SAFE-DIFY-24',
    file: '24-dify-ecommerce-rma-triage.yaml',
    name: 'Hardened Dify E-Commerce Return & Warranty Router',
    category: 'E-Commerce',
    description: 'Classifies return inquiries strictly into warranty/RMA reason codes and emits static return policy instructions.',
    triggerTitle: 'Customer Return Request',
    classifierTitle: 'RMA Policy Classifier',
    classes: [
      { id: 'warranty', name: 'Warranty Claim' },
      { id: 'exchange', name: 'Size Exchange' },
      { id: 'manual', name: 'Manual Support Review' },
    ],
    staticTemplate: 'Your return category has been recorded. Please follow the verified self-service return portal.',
  },
  {
    id: 'SAFE-DIFY-25',
    file: '25-dify-compliance-dsar-intake.yaml',
    name: 'Hardened Dify Privacy / DSAR Intake Router',
    category: 'Legal & Compliance',
    description: 'Routes untrusted privacy requests into fixed DSAR categories requiring out-of-band identity verification before any data lookup.',
    triggerTitle: 'Privacy Intake Submission',
    classifierTitle: 'DSAR Request Classifier',
    classes: [
      { id: 'export', name: 'Data Access Export' },
      { id: 'delete', name: 'Data Erasure Request' },
      { id: 'legal_review', name: 'Manual Legal Triage' },
    ],
    staticTemplate: 'Privacy request logged for out-of-band identity verification by the legal compliance team.',
  },
];

const manifest = [];

for (const spec of N8N_SPECS) {
  const doc = buildSafeN8nTemplate(spec);
  writeFileSync(resolve(OUT_DIR, spec.file), `${JSON.stringify(doc, null, 2)}\n`, 'utf8');
  manifest.push({
    id: spec.id,
    file: spec.file,
    name: spec.name,
    platform: 'n8n',
    category: spec.category,
    license: 'MIT',
    description: spec.description,
    architecture: `${spec.triggerName} -> ${spec.classifierName} (zero tools) -> AST-Clean Schema Gate -> Enum Switch -> ${spec.safeActionName}`,
  });
}

for (const spec of DIFY_SPECS) {
  const yaml = buildSafeDifyYaml(spec);
  writeFileSync(resolve(OUT_DIR, spec.file), yaml, 'utf8');
  manifest.push({
    id: spec.id,
    file: spec.file,
    name: spec.name,
    platform: 'Dify',
    category: spec.category,
    license: 'MIT',
    description: spec.description,
    architecture: `${spec.triggerTitle} -> ${spec.classifierTitle} (no memory/KB) -> if-else Gate -> Static Template -> End`,
  });
}

writeFileSync(
  resolve(OUT_DIR, 'manifest.json'),
  `${JSON.stringify(
    {
      schemaVersion: '1.0.0',
      license: 'MIT',
      totalTemplates: manifest.length,
      n8nCount: N8N_SPECS.length,
      difyCount: DIFY_SPECS.length,
      templates: manifest,
    },
    null,
    2,
  )}\n`,
  'utf8',
);

console.log(`Generated ${manifest.length} MIT hardened reference templates in ${OUT_DIR}`);
