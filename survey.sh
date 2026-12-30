#!/bin/sh
# Read-only targeted checks. Set ANDROID_SERIAL if multiple devices are attached.
set -eu
adb shell '
[ "$(getprop ro.product.device)" = c2q ] && [ "$(getprop ro.product.model)" = SM-N9860 ] || exit 2
for key in ro.bootloader ro.board.platform ro.boot.bootdevice ro.boot.flash.locked; do
  echo "$key=$(getprop "$key")"
done
for node in /sys/class/input/event*/device; do
  case "$(cat "$node/name" 2>/dev/null)" in
    sec_touchscreen|sec_e-pen)
      cat "$node/name"
      readlink -f "$node"
      cat "$node/id/product" "$node/id/vendor" 2>/dev/null || echo "IDs unavailable"
      ;;
  esac
done
for f in /sys/class/lcd/panel/lcd_type /sys/class/sec/tsp/chip_name /sys/block/sda/queue/logical_block_size /sys/block/sda/queue/physical_block_size; do
  echo "$f"
  cat "$f" 2>/dev/null || echo unavailable
done
'
