/*
 * Directed reproducer for check_remote_datareader's incompatible-major path.
 * It reuses the upstream signed credential fixtures and calls the public
 * access-control plugin API.  A supported read-protected governance state is
 * selected in memory because generating a new signed fixture is immaterial to
 * the refcount defect under test.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../../src/security/builtin_plugins/access_control/src/access_control_objects.h"
#include "../../../src/security/builtin_plugins/access_control/src/access_control_parser.h"
#include "../../../src/security/builtin_plugins/tests/validate_remote_permissions/src/validate_remote_permissions_utests.c"

static DDS_Security_PermissionsHandle make_remote_permissions(void)
{
  DDS_Security_PermissionsToken permissions_token;
  DDS_Security_AuthenticatedPeerCredentialToken credential_token;
  DDS_Security_SecurityException exception = DDS_SECURITY_EXCEPTION_INIT;
  DDS_Security_PermissionsHandle handle;

  fill_permissions_token(&permissions_token);
  if (!fill_peer_credential_token(&credential_token, "Test_Permissions_ok.p7s"))
    return DDS_SECURITY_HANDLE_NIL;
  remote_identity_handle++;
  handle = access_control->validate_remote_permissions(
      access_control, auth, local_identity_handle, remote_identity_handle,
      &permissions_token, &credential_token, &exception);
  printf("setup.remote_permissions handle=%lld exception=%d\n",
      (long long) handle, exception.code);
  reset_exception(&exception);
  DDS_Security_DataHolder_deinit((DDS_Security_DataHolder *)&permissions_token);
  DDS_Security_DataHolder_deinit((DDS_Security_DataHolder *)&credential_token);
  return handle;
}

static void enable_read_protection(void)
{
  local_participant_access_rights *local =
      (local_participant_access_rights *)(intptr_t)local_permissions_handle;
  struct topic_rule *rule =
      local->governance_tree->dds->domain_access_rules->domain_rule
          ->topic_access_rules->topic_rule;
  rule->enable_read_access_control->value = true;
}

int main(int argc, char **argv)
{
  DDS_Security_PermissionsHandle remote_handle;
  DDS_Security_SubscriptionBuiltinTopicDataSecure subscription = {0};
  DDS_Security_SecurityException exception = DDS_SECURITY_EXCEPTION_INIT;
  DDS_Security_boolean relay_only = false;
  DDS_Security_boolean result;
  const int trigger = argc == 2 && strcmp(argv[1], "trigger") == 0;

  setvbuf(stdout, NULL, _IONBF, 0);
  plugins = load_plugins(&access_control, &auth, NULL, NULL);
  if (plugins == NULL)
    return 2;
  set_path_to_etc_dir();
  if (validate_local_identity_and_permissions() != 0)
    return 3;
  remote_handle = make_remote_permissions();
  if (remote_handle == DDS_SECURITY_HANDLE_NIL)
    return 4;

  enable_read_protection();
  remote_participant_access_rights *remote =
      (remote_participant_access_rights *)(intptr_t)remote_handle;
  ddsrt_free(remote->permissions->remote_permissions_token_class_id);
  remote->permissions->remote_permissions_token_class_id = ddsrt_strdup(
      trigger ? "DDS:Access:Permissions:2.0" : DDS_ACTOKEN_PERMISSIONS_CLASS_ID);

  subscription.topic_name = "AnyTopic";
  subscription.type_name = "AnyType";
  result = access_control->check_remote_datareader(
      access_control, remote_handle, 0, &subscription, &relay_only, &exception);
  printf("check_remote_datareader mode=%s result=%d exception=%d\n",
      trigger ? "incompatible-major" : "compatible", (int) result,
      exception.code);
  reset_exception(&exception);

  puts("return_permissions_handle.begin=1");
  result = access_control->return_permissions_handle(
      access_control, remote_handle, &exception);
  printf("return_permissions_handle.returned=%d exception=%d\n",
      (int) result, exception.code);
  reset_exception(&exception);

  suite_validate_remote_permissions_fini();
  puts("clean_exit=1");
  return 0;
}
