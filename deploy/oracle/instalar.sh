#!/usr/bin/env bash
# Instala el servidor intermedio de RemotoDeks en un Linux (probado para Ubuntu de Oracle Cloud).
# Uso:  sudo bash instalar.sh            (puerto 47920)
#       sudo PUERTO=50000 bash instalar.sh
# Es seguro ejecutarlo de nuevo: actualiza el programa y conserva la clave.
set -euo pipefail

PUERTO="${PUERTO:-47920}"
AQUI="$(cd "$(dirname "$0")" && pwd)"

if [ "$(id -u)" -ne 0 ]; then
  echo "Ejecuta con sudo:  sudo bash instalar.sh" >&2
  exit 1
fi
for f in remotodeks-relay remotodeks-relay.service; do
  [ -f "$AQUI/$f" ] || { echo "Falta el archivo $f junto a este script." >&2; exit 1; }
done
case "$PUERTO" in ''|*[!0-9]*) echo "PUERTO debe ser un número." >&2; exit 1 ;; esac

echo "• Usuario del servicio (sin shell, sin carpeta personal)"
id remotodeks >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin remotodeks

echo "• Programa en /opt/remotodeks (solo root puede cambiarlo)"
install -d -m 755 -o root -g root /opt/remotodeks
systemctl stop remotodeks-relay 2>/dev/null || true
install -m 755 -o root -g root "$AQUI/remotodeks-relay" /opt/remotodeks/remotodeks-relay

echo "• Servicio de systemd (arranca con la máquina y se reinicia si falla)"
sed "s/@PUERTO@/$PUERTO/" "$AQUI/remotodeks-relay.service" > /etc/systemd/system/remotodeks-relay.service
chmod 644 /etc/systemd/system/remotodeks-relay.service
systemctl daemon-reload
systemctl enable remotodeks-relay >/dev/null 2>&1
systemctl restart remotodeks-relay

echo "• Cortafuegos de la máquina: abrir SOLO el puerto TCP $PUERTO"
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
  ufw allow "$PUERTO/tcp" >/dev/null
  echo "  (ufw)"
elif command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld; then
  firewall-cmd --permanent --add-port="$PUERTO/tcp" >/dev/null
  firewall-cmd --reload >/dev/null
  echo "  (firewalld)"
elif command -v iptables >/dev/null 2>&1; then
  # Las imágenes de Oracle traen iptables con una regla final que rechaza todo: la nuestra
  # va al principio.
  if ! iptables -C INPUT -p tcp --dport "$PUERTO" -j ACCEPT 2>/dev/null; then
    iptables -I INPUT 1 -p tcp --dport "$PUERTO" -j ACCEPT
  fi
  if command -v netfilter-persistent >/dev/null 2>&1; then
    netfilter-persistent save >/dev/null 2>&1 || true
  elif [ -d /etc/iptables ]; then
    iptables-save > /etc/iptables/rules.v4
  fi
  echo "  (iptables)"
else
  echo "  No encontré cortafuegos que configurar."
fi

# Esperar a que el servidor cree su clave.
for _ in $(seq 1 20); do
  [ -s /var/lib/remotodeks-relay/relay-key.txt ] && break
  sleep 0.5
done
if ! systemctl is-active --quiet remotodeks-relay; then
  echo "El servicio no arrancó. Mira por qué con:  journalctl -u remotodeks-relay -n 30" >&2
  exit 1
fi

IP="$(curl -fsS --max-time 8 https://api.ipify.org 2>/dev/null || echo 'IP-PUBLICA-DE-ESTE-SERVIDOR')"
CLAVE="$(cat /var/lib/remotodeks-relay/relay-key.txt)"

cat <<EOF

  ✔ Servidor intermedio instalado y corriendo (puerto $PUERTO).

  Este es el relay.txt para TODAS tus PCs con Windows (junto a remotodeks.exe):

    servidor=$IP:$PUERTO
    clave=$CLAVE

  La clave es secreta: no la publiques ni la mandes por chat o correo.
  Falta UN paso en la nube de Oracle (no se puede hacer desde aquí):
  abrir el puerto TCP $PUERTO en la "lista de seguridad" de tu red virtual.

  Comandos útiles:
    sudo systemctl status remotodeks-relay      ver si está corriendo
    sudo journalctl -u remotodeks-relay -f      ver lo que pasa en vivo
EOF
