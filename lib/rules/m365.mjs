// Microsoft 365 PowerShell: Exchange Online and Security & Compliance (no noun prefix),
// MSOnline (Msol), SharePoint Online (SPO), PnP, Microsoft Teams (Team, Cs), Power Platform
// admin, and AADInternals (AADInt). These act on the same Entra ID tenant as Azure, so they
// follow the Azure level.
import { F } from './common.mjs';

const PREFIX = /^(Msol|PnP|SPO|AADInt|Team|Cs|EXO|AdminPowerApp|AdminFlow|AdminPowerAppEnvironment|PowerApp|PowerAppEnvironment|IPP|Intune|DlpSensitiveInformationType)(?=[A-Z]|$)/;

// Exchange Online / Security & Compliance nouns.
const EXO_NOUNS = new Set(`Mailbox MailboxPermission MailboxFolderPermission MailboxAutoReplyConfiguration MailboxAuditBypassAssociation MailboxExportRequest
MailboxImportRequest MailboxRestoreRequest MailboxSearch MailboxRegionalConfiguration MailboxCalendarConfiguration MailboxJunkEmailConfiguration MailboxStatistics
MailboxFolderStatistics MailboxPlan RecipientPermission InboxRule TransportRule TransportConfig MailContact MailUser DistributionGroup DistributionGroupMember
DynamicDistributionGroup UnifiedGroup UnifiedGroupLinks CASMailbox CASMailboxPlan OrganizationConfig AdminAuditLogConfig AcceptedDomain RemoteDomain
InboundConnector OutboundConnector ManagementRoleAssignment ManagementRole ManagementScope RoleGroup RoleGroupMember ApplicationAccessPolicy
HostedContentFilterPolicy HostedContentFilterRule HostedOutboundSpamFilterPolicy HostedOutboundSpamFilterRule HostedConnectionFilterPolicy AntiPhishPolicy
AntiPhishRule MalwareFilterPolicy MalwareFilterRule SafeLinksPolicy SafeLinksRule SafeAttachmentPolicy SafeAttachmentRule ProtectionAlert ActivityAlert
ComplianceSearch ComplianceSearchAction ComplianceCase ComplianceCaseMember ComplianceTag RetentionPolicy RetentionPolicyTag RetentionCompliancePolicy
RetentionComplianceRule DlpCompliancePolicy DlpComplianceRule Label LabelPolicy AutoSensitivityLabelPolicy AutoSensitivityLabelRule CaseHoldPolicy
CaseHoldRule InformationBarrierPolicy UnifiedAuditLogRetentionPolicy UnifiedAuditLog MessageTrace MessageTraceDetail MessageTraceV2 QuarantineMessage
MobileDevice MobileDeviceMailboxPolicy OwaMailboxPolicy SharingPolicy AuthenticationPolicy JournalRule AtpPolicyForO365 ReportSubmissionPolicy
TenantAllowBlockListItems TenantAllowBlockListSpoofItems PhishSimOverridePolicy EmailAddressPolicy AddressBookPolicy OrganizationRelationship
IntraOrganizationConnector HybridConfiguration MigrationBatch MigrationEndpoint MoveRequest CalendarProcessing Recipient User Group Contact Place
eDiscoveryCaseAdmin AuditConfig AuditConfigurationPolicy AuditConfigurationRule ExoMailbox ExoMailboxPermission ExoRecipientPermission ExoMailboxStatistics
ExoCasMailbox ExoMailboxFolderPermission ExoRecipient ExoMailboxFolderStatistics HoldCompliancePolicy HoldComplianceRule MessageClassification
ServicePrincipal ExchangeOnline IPPSSession EOPProtectionPolicyRule ATPProtectionPolicyRule ATPBuiltInProtectionRule ExternalInOutlook
OrganizationSegment SupervisoryReviewPolicyV2 FeatureConfiguration`.split(/\s+/).map((s) => s.toLowerCase()));

// PowerShell ignores case: set-msoluserpassword runs Set-MsolUserPassword. Distinctive prefixes match in
// any case; short ones (Cs, Team) only with the Teams words that follow them.
const PREFIX_ANY_CASE = /^(msol|pnp(?!device)|spo|aadint|exo|adminpowerapp|adminflow|intune|cs(online|tenant|teams|call|phone|voice|application|inbound|outbound|hybrid|meeting|external|dial|emergency|user|group|batch|ad[A-Z]?|audio|conferencing|effective|personal|private|sharedcall|autoattendant|callqueue|lis)|team(user|channel|channeluser|fundsettings|guestsettings|membersettings|messagingsettings|discoverysettings|sapp|targetinghierarchy|template)?$)/i;
export function isM365Cmdlet(name) {
  const m = /^([a-z]+)-(\w+)$/i.exec(String(name));
  if (!m) return false;
  return PREFIX.test(m[2]) || PREFIX_ANY_CASE.test(m[2]) || EXO_NOUNS.has(m[2].toLowerCase());
}

const has = (params, ...names) => names.some((n) => params?.named?.has(n));
const val = (params, n) => String(params?.named?.get(n) ?? '');
const isFalse = (v) => /^\$?false$|^0$/i.test(v.trim());
const isTrue = (v) => v === 'true' || /^\$?true$|^1$/i.test(v.trim());

export function classifyM365Cmdlet(name, params) {
  const lower = name.toLowerCase();
  const [verb, noun] = lower.split('-');
  const target = params?.named?.get('identity') ?? params?.named?.get('userprincipalname') ?? params?.named?.get('name') ?? params?.positional?.[0] ?? '';
  const summary = target && target !== true ? `${name} ${String(target).slice(0, 80)}` : name;
  const add = (cat, rule, note) => F(cat, 'azure', rule, summary, { note });

  // Sign-in / session.
  if (/^(connect|disconnect)$/.test(verb)) return [add('context', 'm365.connect')];
  // Audit and alerting off.
  if (lower === 'set-adminauditlogconfig' && (isFalse(val(params, 'unifiedauditlogingestionenabled')) || isFalse(val(params, 'adminauditlogenabled')))) return [add('tamper', 'm365.audit-off', 'turns off the unified audit log')];
  if (/^set-(mailbox|exomailbox)$/.test(lower) && has(params, 'auditenabled') && isFalse(val(params, 'auditenabled'))) return [add('tamper', 'm365.audit-off', 'turns off mailbox auditing')];
  if (lower === 'set-mailboxauditbypassassociation' && isTrue(val(params, 'auditbypassenabled'))) return [add('tamper', 'm365.audit-bypass', 'hides an account\'s mailbox activity from auditing')];
  if (lower === 'set-organizationconfig' && isTrue(val(params, 'auditdisabled'))) return [add('tamper', 'm365.audit-off', 'turns off mailbox auditing for the whole tenant')];
  if (/^(remove|disable)-(protectionalert|activityalert|retentioncompliancepolicy|retentioncompliancerule|dlpcompliancepolicy|dlpcompliancerule|unifiedauditlogretentionpolicy|journalrule|holdcompliancepolicy|caseholdpolicy|caseholdrule|auditconfigurationpolicy|antiphishpolicy|malwarefilterpolicy|safelinkspolicy|safeattachmentpolicy)$/.test(lower)) return [add('tamper', 'm365.security.remove', 'removes alerting, retention, DLP or mail protection')];
  // Mail leaving the tenant.
  if (/^(new|set)-inboxrule$/.test(lower) && has(params, 'forwardto', 'forwardasattachmentto', 'redirectto')) return [add('exfil', 'm365.forward', 'forwards mail to another address (a common attacker persistence trick)')];
  if (/^set-(mailbox|exomailbox)$/.test(lower) && has(params, 'forwardingsmtpaddress', 'forwardingaddress', 'delivertomailboxandforward')) return [add('exfil', 'm365.forward', 'forwards all mail to another address')];
  if (/^(new|set)-transportrule$/.test(lower) && has(params, 'redirectmessageto', 'blindcopyto', 'copyto', 'addtorecipients', 'addmanageremailaddresses')) return [add('exfil', 'm365.forward', 'copies or redirects the organisation\'s mail')];
  if (lower === 'new-mailboxexportrequest') return [add('exfil', 'm365.export', 'exports a mailbox to a PST file')];
  if (lower === 'new-compliancesearchaction' && has(params, 'purge')) return [add('delete', 'm365.purge', 'deletes the matching mail from every searched mailbox')];
  if (lower === 'new-compliancesearchaction' && has(params, 'export')) return [add('exfil', 'm365.export', 'exports search results')];
  if (lower === 'search-mailbox' && has(params, 'deletecontent')) return [add('delete', 'm365.purge', 'deletes the matching mail')];
  if (lower === 'search-mailbox' && has(params, 'targetmailbox')) return [add('write', 'm365.search-copy', 'copies matching mail into another mailbox')];
  // Read-only reconnaissance.
  if (/^invoke-aadint(recon|userenumeration)\w*$/.test(lower)) return [add('read', 'm365.recon')];
  // Tokens and credentials.
  if (/^(get|export)-aadint\w*(token|password|key|secret|hash|credential|cache|prt|cert)\w*$/.test(lower) || lower === 'get-pnpaccesstoken' || lower === 'get-pnpgraphaccesstoken') return [add('secret', 'm365.token', 'returns tokens, keys or password hashes')];
  // Access.
  if (/^(add|remove)-(mailboxpermission|recipientpermission|mailboxfolderpermission|rolegroupmember|msolrolemember|msolgroupmember|pnpsitecollectionadmin|teamuser|spositegroup|spouser)$/.test(lower)
    || /^(new|remove|set)-(managementroleassignment|applicationaccesspolicy|managementscope|rolegroup)$/.test(lower)
    || /^(set|new|remove|reset)-msol(userpassword|serviceprincipalcredential|domainauthentication|domainfederationsettings|federateddomain|companysettings|userprincipalname|serviceprincipal)$/.test(lower)
    || /^(set|new|add|update|grant|enable|remove|invoke|register|open|join)-aadint/.test(lower)
    || /^grant-(pnp|spo|cs)/.test(lower) || /^(set-spouser)$/.test(lower) && has(params, 'issitecollectionadmin')) {
    return [add('privileged', 'm365.access', 'changes who can read mail, sites or tenant settings')];
  }
  if (/^(remove|clear|uninstall|unregister)$/.test(verb)) return [add('delete', 'm365.delete')];
  if (/^(get|search|test|find|show|measure|export|resolve|trace|compare|select)$/.test(verb)) return [add('read', 'm365.read')];
  if (/^(new|set|add|update|enable|disable|start|stop|resume|suspend|complete|invoke|import|publish|install|restore|submit|grant|revoke|register|send|move|rename|copy|approve|deny|block|unblock|release|delete|reset|sync|convert|upgrade|undo|redo|request|enter|exit|initialize|lock|unlock|use|write|save|edit|merge|close|open|join|push|repair)$/.test(verb)) {
    if (verb === 'delete') return [add('delete', 'm365.delete')];
    if (/^(user|group|serviceprincipal|application|role)/.test(noun.replace(/^(msol|azuread|cs|team|pnp|spo)/, ''))) return [add('privileged', 'm365.directory', 'changes users, groups or apps in the tenant')];
    return [add('write', 'm365.write')];
  }
  return [add('unknown', 'm365.unknown', `unknown verb "${verb}"`)];
}
