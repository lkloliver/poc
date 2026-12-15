/*
 * Directed reproducer for set_remote_datawriter_crypto_tokens cleanup.
 *
 * This deliberately reuses the upstream unit-test fixture in a standalone
 * process.  No production source is modified.  The first valid call leaves
 * the function's two-element stack frame with freed pointer values; the
 * malformed call then stops after token 0 and cleanup visits uninitialized
 * element 1.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../../src/security/builtin_plugins/tests/set_remote_datawriter_crypto_tokens/src/set_remote_datawriter_crypto_tokens_utests.c"

static int fixture_init_plain(void)
{
  allocate_shared_secret();
  plugins = load_plugins(NULL, NULL, &crypto, NULL);
  if (plugins == NULL || register_local_participant() != 0 ||
      register_remote_participant() != 0 || register_local_datareader() != 0 ||
      register_remote_datawriter() != 0)
    return -1;
  return 0;
}

static void make_token0_inner_invalid(DDS_Security_DatawriterCryptoTokenSeq *tokens)
{
  DDS_Security_OctetSeq *value =
      &tokens->_buffer[0].binary_properties._buffer[0].value;
  ddsrt_free(value->_buffer);
  value->_buffer = ddsrt_malloc(1);
  value->_buffer[0] = 0;
  value->_length = value->_maximum = 1;
}

int main(int argc, char **argv)
{
  DDS_Security_DatawriterCryptoTokenSeq tokens = {0};
  DDS_Security_SecurityException exception = DDS_SECURITY_EXCEPTION_INIT;
  DDS_Security_boolean result;
  const int trigger = argc == 2 && strcmp(argv[1], "trigger") == 0;

  setvbuf(stdout, NULL, _IONBF, 0);
  if (fixture_init_plain() != 0)
  {
    fprintf(stderr, "fixture initialization failed\n");
    return 2;
  }

  create_writer_tokens(&tokens, 2);
  result = crypto->crypto_key_exchange->set_remote_datawriter_crypto_tokens(
      crypto->crypto_key_exchange, local_reader_crypto, remote_writer_crypto,
      &tokens, &exception);
  printf("control.valid_two_tokens result=%d exception=%d\n",
      (int) result, exception.code);
  if (!result)
    return 3;
  reset_exception(&exception);

  if (!trigger)
  {
    DDS_Security_DataHolderSeq_deinit(&tokens);
    suite_set_remote_datawriter_crypto_tokens_fini();
    puts("control.clean_exit=1");
    return 0;
  }

  make_token0_inner_invalid(&tokens);
  puts("trigger.calling_malformed_two_tokens=1");
  result = crypto->crypto_key_exchange->set_remote_datawriter_crypto_tokens(
      crypto->crypto_key_exchange, local_reader_crypto, remote_writer_crypto,
      &tokens, &exception);
  printf("trigger.returned result=%d exception=%d\n", (int) result, exception.code);

  reset_exception(&exception);
  DDS_Security_DataHolderSeq_deinit(&tokens);
  suite_set_remote_datawriter_crypto_tokens_fini();
  return result ? 4 : 0;
}
