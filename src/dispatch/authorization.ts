/**
 * 授权交接件的别名入口。主实现见 ./grant.js；
 * 该模块以 `authorization` 命名提供同一套能力，便于按“授权单”语义引用。
 */
export {
  GRANT_FORMAT as AUTHORIZATION_FORMAT,
  GRANT_BUNDLE_FORMAT as AUTHORIZATION_BUNDLE_FORMAT,
  GRANT_BUDGET as AUTHORIZATION_BUDGET,
  GRANT_LIMIT_MIN as AUTHORIZATION_LIMIT_MIN,
  GRANT_LIMIT_MAX as AUTHORIZATION_LIMIT_MAX,
  createGrant,
  parseGrant,
  canonicalDigest,
  grantIndexDigest,
  packGrant as packAuthorization,
  openGrant as openAuthorization,
  packGrantDocument as packAuthorizationDocument,
  packGrant,
  openGrant,
} from "./grant.js";
export type {
  GrantSelector,
  GrantSpec,
  Grant,
  GrantEntry,
  GrantSourceFile,
  GrantBundle,
  GrantRecord,
  GrantReplay,
  GrantReceipt,
} from "./grant.js";
