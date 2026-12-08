ORIGIN="orion"
for pub in ~/.ssh/*.pub; do
  [ -e "$pub" ] || continue
  base=$(basename "$pub" .pub)
  priv="${pub%.pub}"
  target="$pub"
  [ -e "$priv" ] && target="$priv"
  modified_date=$(date -r "$target" +%Y-%m-%d 2>/dev/null || stat -c %y "$target" 2>/dev/null | cut -d' ' -f1)
  read -r size fp rest < <(ssh-keygen -lf "$pub")
  alg=$(echo "$rest" | grep -oE '\([^)]+\)$' | tr -d '()')
  comment=$(echo "$rest" | sed -E 's/[[:space:]]*\([^)]+\)$//')
  printf "%s\t%s\t%s\t%s\t%s\t%s\t%s\t\n" "$base" "$alg" "$size" "$fp" "$comment" "$ORIGIN" "$modified_date"
done
