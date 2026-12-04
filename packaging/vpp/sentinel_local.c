/* SPDX-License-Identifier: Apache-2.0
 * Sentinel local IPFIX sink for VPP 25.10 flowprobe. No FIB, TAP or NIC TX.
 * Called only for flowprobe-generated export frames, never captured packets.
 */
#include <vlib/vlib.h>
#include <vnet/vnet.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>

static int sentinel_fd = -1;
static u16 sentinel_port;
static u64 sentinel_sent, sentinel_errors;

/* Return 1 iff the frame was consumed. Caller must not submit/free it again. */
int
sentinel_flowprobe_send_frame (vlib_main_t *vm, vlib_frame_t *frame)
{
  if (sentinel_fd < 0)
    return 0;
  u32 *indices = vlib_frame_vector_args (frame);
  for (u32 i = 0; i < frame->n_vectors; ++i)
    {
      vlib_buffer_t *b = vlib_get_buffer (vm, indices[i]);
      const u8 *packet = vlib_buffer_get_current (b);
      /* Flowprobe always builds contiguous IPv4 + UDP export buffers. */
      if (b->current_length < 44 || (b->flags & VLIB_BUFFER_NEXT_PRESENT) ||
          packet[0] != 0x45 || packet[9] != 17 ||
          send (sentinel_fd, packet + 28, b->current_length - 28,
                MSG_DONTWAIT | MSG_NOSIGNAL) != b->current_length - 28)
        __atomic_fetch_add (&sentinel_errors, 1, __ATOMIC_RELAXED);
      else
        __atomic_fetch_add (&sentinel_sent, 1, __ATOMIC_RELAXED);
    }
  vlib_buffer_free (vm, indices, frame->n_vectors);
  vlib_frame_free (vm, frame);
  return 1;
}

static clib_error_t *
sentinel_local_command (vlib_main_t *vm, unformat_input_t *input,
                        vlib_cli_command_t *cmd)
{
  u32 port = 4740;
  int disable = 0;
  while (unformat_check_input (input) != UNFORMAT_END_OF_INPUT)
    {
      if (unformat (input, "port %u", &port))
        ;
      else if (unformat (input, "disable"))
        disable = 1;
      else
        return clib_error_return (0, "expected [port 4740] or disable");
    }
  if (!disable && (port < 1024 || port > 65535))
    return clib_error_return (0, "port must be 1024..65535");
  int fd = -1;
  if (!disable)
    {
      fd = socket (AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
      if (fd < 0)
        return clib_error_return_unix (0, "socket");
      struct sockaddr_in local = { .sin_family = AF_INET,
        .sin_addr.s_addr = htonl (INADDR_LOOPBACK) };
      struct sockaddr_in peer = { .sin_family = AF_INET,
        .sin_port = htons ((u16) port),
        .sin_addr.s_addr = htonl (INADDR_LOOPBACK) };
      if (bind (fd, (struct sockaddr *) &local, sizeof local) ||
          connect (fd, (struct sockaddr *) &peer, sizeof peer))
        {
          close (fd);
          return clib_error_return_unix (0, "loopback IPFIX socket");
        }
    }
  vlib_worker_thread_barrier_sync (vm);
  if (sentinel_fd >= 0)
    close (sentinel_fd);
  sentinel_fd = fd;
  sentinel_port = disable ? 0 : port;
  vlib_worker_thread_barrier_release (vm);
  return 0;
}

VLIB_CLI_COMMAND (sentinel_local_cli, static) = {
  .path = "sentinel flowprobe local",
  .short_help = "sentinel flowprobe local [port 4740] [disable]",
  .function = sentinel_local_command,
};

static clib_error_t *
sentinel_local_show (vlib_main_t *vm, unformat_input_t *input,
                     vlib_cli_command_t *cmd)
{
  vlib_cli_output (vm, "enabled %u collector 127.0.0.1:%u sent %llu errors %llu",
    sentinel_fd >= 0, sentinel_port,
    (unsigned long long) __atomic_load_n (&sentinel_sent, __ATOMIC_RELAXED),
    (unsigned long long) __atomic_load_n (&sentinel_errors, __ATOMIC_RELAXED));
  return 0;
}
VLIB_CLI_COMMAND (sentinel_local_show_cli, static) = {
  .path = "show sentinel flowprobe local",
  .short_help = "show sentinel flowprobe local",
  .function = sentinel_local_show,
};
