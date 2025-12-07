winget install ShiningLight.OpenSSL.Light
$env:PATH += ";C:\Program Files\OpenSSL-Win64\bin"
openssl genrsa -des3 -out homelabCA.key 4096

openssl req -new -x509 -days 3650 -key homelabCA.key -out homelabCA.crt

openssl genrsa -out wildcard.key 2048

New-Item -Path "wildcard.cnf" -ItemType File -Value "
[req]
default_md = sha256
prompt = no
req_extensions = req_ext
distinguished_name = req_distinguished_name
[req_distinguished_name]
commonName = *.homelab.local
countryName = US
stateOrProvinceName = IA
localityName = Creston
organizationName = HomeLab
[req_ext]
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=critical,serverAuth,clientAuth
subjectAltName = @alt_names
[alt_names]
DNS.1=homelab.local
DNS.2=*.homelab.local
"

openssl req -new -nodes -key wildcard.key -config wildcard.cnf -out wildcard.csr

openssl req -noout -text -in wildcard.csr

openssl x509 -req -in wildcard.csr -CA homelabCA.crt -CAkey homelabCA.key -CAcreateserial -out wildcard.crt -days 1024 -sha256 -extfile wildcard.cnf -extensions req_ext
