/** Catalog of App-ID OAuth providers shown under the admin SSO OAuth family. */

export type OauthAppKind = "feishu" | "dingtalk" | "wecom" | "iam";

export interface OauthProviderDef {
  kind: OauthAppKind;
  /** When false, show a collapsed placeholder until the adapter ships. */
  available: boolean;
  titleKey: string;
  descKey: string;
  /** Fallback login button label when display_name is empty. */
  defaultNameKey: string;
  enabledAriaKey: string;
  /** Feishu/Lark region selector. */
  hasRegion?: boolean;
  /** WeCom CorpApp Agent ID in ``extra.agent_id``. */
  hasAgentId?: boolean;
  /** Override default App ID field label (e.g. WeCom CorpID). */
  clientIdKey?: string;
  /** Override default App Secret field label. */
  clientSecretKey?: string;
  /**
   * WeCom registers a host-only “授权回调域”, not the full callback path.
   * When true, the admin aside also shows the hostname to copy.
   */
  showCallbackDomain?: boolean;
  /** Unified authentication centre: origin pair, entity id and SM4 logout key. */
  hasIamSettings?: boolean;
  redirectHintKey?: string;
  redirectDocsKey?: string;
}

export const OAUTH_APP_PROVIDERS: OauthProviderDef[] = [
  {
    kind: "feishu",
    available: true,
    titleKey: "adminSso.feishuTitle",
    descKey: "adminSso.feishuDesc",
    defaultNameKey: "login.providerKind.feishu",
    enabledAriaKey: "adminSso.feishuEnabled",
    hasRegion: true,
  },
  {
    kind: "dingtalk",
    available: true,
    titleKey: "adminSso.dingtalkTitle",
    descKey: "adminSso.dingtalkDesc",
    defaultNameKey: "login.providerKind.dingtalk",
    enabledAriaKey: "adminSso.dingtalkEnabled",
  },
  {
    kind: "wecom",
    available: true,
    titleKey: "adminSso.wecomTitle",
    descKey: "adminSso.wecomDesc",
    defaultNameKey: "login.providerKind.wecom",
    enabledAriaKey: "adminSso.wecomEnabled",
    hasAgentId: true,
    clientIdKey: "adminSso.wecomCorpId",
    clientSecretKey: "adminSso.wecomSecret",
    showCallbackDomain: true,
    redirectHintKey: "adminSso.wecomRedirectHint",
    redirectDocsKey: "adminSso.wecomRedirectDocs",
  },
  {
    kind: "iam",
    available: true,
    titleKey: "adminSso.iamTitle",
    descKey: "adminSso.iamDesc",
    defaultNameKey: "login.providerKind.iam",
    enabledAriaKey: "adminSso.iamEnabled",
    clientIdKey: "adminSso.iamClientId",
    clientSecretKey: "adminSso.iamClientSecret",
    redirectHintKey: "adminSso.iamRedirectHint",
    redirectDocsKey: "adminSso.iamRedirectDocs",
    hasIamSettings: true,
  },
];
