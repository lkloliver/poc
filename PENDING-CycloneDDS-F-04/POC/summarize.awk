function value(name,    i, a) {
  for (i = 1; i <= NF; i++) {
    split($i, a, "=")
    if (a[1] == name)
      return a[2] + 0
  }
  return 0
}

$1 == "METRIC" {
  phase = ""
  for (i = 1; i <= NF; i++) {
    split($i, a, "=")
    if (a[1] == "phase") phase = a[2]
  }
  if (phase == "alive") {
    x = value("proxies")
    y = value("malloc_in_use_delta")
    z = value("rss_delta")
    n++; sx += x; sy += y; sz += z
    sxx += x*x; syy += y*y; szz += z*z
    sxy += x*y; sxz += x*z
    peak_y = y; peak_z = z; peak_x = x
  } else if (phase == "after_dispose") {
    dispose_count = value("proxies")
    dispose_y = value("malloc_in_use_delta")
  } else if (phase == "after_wait") {
    wait_count = value("proxies")
  } else if (phase == "after_teardown") {
    teardown_y = value("malloc_in_use_delta")
  }
}

END {
  denom = n*sxx - sx*sx
  slope_y = (n*sxy - sx*sy) / denom
  slope_z = (n*sxz - sx*sz) / denom
  r2_y = ((n*sxy-sx*sy)^2) / ((n*sxx-sx*sx)*(n*syy-sy*sy))
  r2_z = ((n*sxz-sx*sz)^2) / ((n*sxx-sx*sx)*(n*szz-sz*sz))
  reclaimed = 100 * (peak_y - dispose_y) / peak_y
  printf "alive_points=%d\n", n
  printf "malloc_slope_bytes_per_proxy=%.2f\n", slope_y
  printf "malloc_linearity_r2=%.8f\n", r2_y
  printf "rss_slope_bytes_per_proxy=%.2f\n", slope_z
  printf "rss_linearity_r2=%.8f\n", r2_z
  printf "peak_proxies=%.0f\n", peak_x
  printf "peak_malloc_delta_bytes=%.0f\n", peak_y
  printf "peak_rss_delta_bytes=%.0f\n", peak_z
  printf "after_wait_proxies=%.0f\n", wait_count
  printf "after_dispose_proxies=%.0f\n", dispose_count
  printf "malloc_reclaimed_after_dispose_percent=%.2f\n", reclaimed
  printf "malloc_delta_after_teardown_bytes=%.0f\n", teardown_y
  printf "alive_packet_bytes=164\n"
  printf "persistent_malloc_to_wire_amplification=%.2f\n", slope_y / 164
}
