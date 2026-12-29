package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

// 证书对两个名称都有效，因此连到另一个名称时只有宿主会拒绝。
const (
	approvedName = "ai.kf.invalid"
	otherName    = "other.kf.invalid"
)

// server 只监听本机，记下每个请求带来的 Key。
type server struct {
	address string
	roots   *x509.CertPool
	mutex   sync.Mutex
	keys    []string
}

func startServer() *server {
	certificate, roots := selfSigned()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	check(err == nil, "监听：%v", err)
	s := &server{address: listener.Addr().String(), roots: roots}
	web := &http.Server{Handler: s, ReadTimeout: limit, WriteTimeout: limit}
	config := &tls.Config{
		Certificates: []tls.Certificate{certificate},
		MinVersion:   tls.VersionTLS12,
	}
	go func() { _ = web.Serve(tls.NewListener(listener, config)) }()
	return s
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	_, _ = io.Copy(io.Discard, r.Body)
	key, bearer := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !bearer || r.URL.Path != "/v1/responses" {
		key = "unexpected"
	}
	s.mutex.Lock()
	s.keys = append(s.keys, key)
	s.mutex.Unlock()
	_, _ = io.WriteString(w, "{}")
}

func (s *server) received() []string {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	return slices.Clone(s.keys)
}

func (s *server) url(name string) string {
	_, port, err := net.SplitHostPort(s.address)
	check(err == nil, "监听地址：%v", err)
	return fmt.Sprintf("https://%s:%s/v1", name, port)
}

func selfSigned() (tls.Certificate, *x509.CertPool) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(err == nil, "私钥：%v", err)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		DNSNames:              []string{approvedName, otherName},
	}
	raw, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	check(err == nil, "证书：%v", err)
	parsed, err := x509.ParseCertificate(raw)
	check(err == nil, "证书：%v", err)
	roots := x509.NewCertPool()
	roots.AddCert(parsed)
	return tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: key}, roots
}
