#!/bin/sh
# Regenerates the TEST-ONLY certificates used by tls.test.js. These keys are not secret and
# must never be trusted anywhere. Certificates use fixed dates so the tests stay deterministic.
set -e
rm -rf work *.pem && mkdir work && cd work

mkca() { # name subject
  mkdir "$1" && touch "$1/index.txt" && echo 1000 > "$1/serial"
  cat > "$1/ca.cnf" <<CNF
[ca]
default_ca = CA
[CA]
dir = ./$1
database = ./$1/index.txt
new_certs_dir = ./$1
serial = ./$1/serial
default_md = sha256
policy = pol
unique_subject = no
copy_extensions = none
[pol]
commonName = supplied
organizationName = optional
countryName = optional
[req]
distinguished_name = dn
prompt = no
[dn]
CN = x
[v3_ca]
basicConstraints = critical,CA:TRUE
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
CNF
  openssl req -x509 -newkey rsa:2048 -nodes -keyout "$1/ca.key" -out "$1/ca.crt" -days 36500 -subj "$2" -config "$1/ca.cnf" -extensions v3_ca 2>/dev/null
}

leaf() { # ca name san subject start end
  cat > "$2.ext" <<EXT
basicConstraints = CA:FALSE
keyUsage = critical,digitalSignature,keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:$3
EXT
  openssl req -new -newkey rsa:2048 -nodes -keyout "$2.key" -out "$2.csr" -subj "$4" 2>/dev/null
  openssl ca -batch -config "$1/ca.cnf" -cert "$1/ca.crt" -keyfile "$1/ca.key" -in "$2.csr" -out "$2.crt" \
    -startdate "$5" -enddate "$6" -extfile "$2.ext" -notext 2>/dev/null
}

mkca trusted "/C=US/O=WebTrust Test Org/CN=WebTrust Test CA"
mkca other   "/C=US/O=Unknown Test Org/CN=Unknown Test CA"

leaf trusted valid     valid.test.example "/CN=valid.test.example"  20200101000000Z 21200101000000Z
leaf trusted expired   valid.test.example "/CN=valid.test.example"  20190101000000Z 20200101000000Z
leaf trusted notyet    valid.test.example "/CN=valid.test.example"  21000101000000Z 21010101000000Z
leaf trusted wrongname other.test.example "/CN=other.test.example"  20200101000000Z 21200101000000Z
leaf other   untrusted valid.test.example "/CN=valid.test.example"  20200101000000Z 21200101000000Z

# Self-signed leaf (not issued by any CA)
openssl req -x509 -newkey rsa:2048 -nodes -keyout selfsigned.key -out selfsigned.crt -days 36500 \
  -subj "/CN=valid.test.example" -addext "subjectAltName=DNS:valid.test.example" 2>/dev/null

for n in valid expired notyet wrongname untrusted selfsigned; do cp $n.crt ../$n.cert.pem; cp $n.key ../$n.key.pem; done
cp trusted/ca.crt ../ca.pem
cd .. && rm -rf work
