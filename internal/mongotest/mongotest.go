// Package mongotest starts what the MongoDB-backed tests share: a three-node replica set with TLS,
// examples/mongodb-setup.js applied to it, and an OIDC issuer.
package mongotest

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	osexec "os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/exec"
	"github.com/testcontainers/testcontainers-go/wait"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"go.mongodb.org/mongo-driver/v2/mongo/writeconcern"
)

// Databases are the served ones; examples/mongodb-setup.js creates their users. Hidden is not served.
var Databases = []string{"catalog", "orders"}

const (
	Hidden       = "hidden"
	rootPassword = "root-secret"
	// Documents is how many documents orders.items holds.
	Documents = 3000
)

// Image is the MongoDB version under test.
func Image() string {
	if v := os.Getenv("MONGOAUTH_TEST_MONGO"); v != "" {
		return "mongo:" + v
	}
	return "mongo:8.0"
}

// Env is one started replica set. Its members listen on localhost, on the host's network.
type Env struct {
	Dir               string
	Members           []string
	CertFile, KeyFile string
	Roots             *x509.CertPool
	Issuer            *Issuer
	// Root is a client with every right that follows the primary.
	Root       *mongo.Client
	containers []testcontainers.Container
}

// RepoFile is the path of a file relative to the repository root.
func RepoFile(rel string) string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "..", "..", rel)
}

// FreePort returns a loopback port nothing listens on.
func FreePort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port, nil
}

// Start runs the replica set and returns a stop function, which is never nil.
func Start(dir string) (*Env, func(), error) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	e := &Env{Dir: dir, Issuer: NewIssuer()}
	stop := func() {
		if e.Root != nil {
			_ = e.Root.Disconnect(context.Background())
		}
		for _, c := range e.containers {
			_ = testcontainers.TerminateContainer(c, testcontainers.StopTimeout(0))
		}
		e.Issuer.Close()
	}
	var err error
	if e.CertFile, e.KeyFile, err = WriteCert(dir); err != nil {
		return nil, stop, err
	}
	cert, _ := os.ReadFile(e.CertFile)
	key, _ := os.ReadFile(e.KeyFile)
	e.Roots = x509.NewCertPool()
	e.Roots.AppendCertsFromPEM(cert)
	keyFile := make([]byte, 48)
	_, _ = rand.Read(keyFile)
	members := make([]testcontainers.Container, 3)
	errs := make([]error, 3)
	var wg sync.WaitGroup
	for i := range members {
		port, err := FreePort()
		if err != nil {
			return nil, stop, err
		}
		e.Members = append(e.Members, "localhost:"+strconv.Itoa(port))
		wg.Go(func() {
			members[i], errs[i] = testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{Started: true, ContainerRequest: testcontainers.ContainerRequest{
				Image: Image(),
				// The image's entrypoint changes user, which could then not read the key file.
				Entrypoint: []string{"mongod"},
				Cmd: []string{"--replSet", "rs0", "--port", strconv.Itoa(port), "--bind_ip", "127.0.0.1", "--keyFile", "/keyfile", "--tlsMode", "requireTLS",
					"--tlsCertificateKeyFile", "/server.pem", "--tlsCAFile", "/server.pem", "--tlsAllowConnectionsWithoutCertificates",
					"--wiredTigerCacheSizeGB", "0.25", "--networkMessageCompressors", "zlib,snappy,zstd"},
				User: "root",
				Files: []testcontainers.ContainerFile{
					{Reader: bytes.NewReader(append(slices.Clone(cert), key...)), ContainerFilePath: "/server.pem", FileMode: 0o400},
					{Reader: strings.NewReader(base64.StdEncoding.EncodeToString(keyFile)), ContainerFilePath: "/keyfile", FileMode: 0o400},
				},
				HostConfigModifier: func(h *container.HostConfig) { h.NetworkMode = "host" },
				WaitingFor:         wait.ForLog("Waiting for connections").WithStartupTimeout(2 * time.Minute),
			}})
		})
	}
	wg.Wait()
	for _, c := range members {
		if c != nil {
			e.containers = append(e.containers, c)
		}
	}
	if err := errors.Join(errs...); err != nil {
		return nil, stop, fmt.Errorf("start mongod: %w", err)
	}
	if err := e.setup(ctx); err != nil {
		return nil, stop, fmt.Errorf("setup: %w", err)
	}
	return e, stop, nil
}

// uri is a connection string for hosts with TLS; login is "user:password@" or empty.
func (e *Env) uri(login, hosts, more string) string {
	return "mongodb://" + login + hosts + "/?tls=true&tlsCAFile=" + e.CertFile + "&" + more
}

func (e *Env) setup(ctx context.Context) error {
	// The localhost exception lets the first user be created without a login.
	first, err := mongo.Connect(options.Client().ApplyURI(e.uri("", e.Members[0], "directConnection=true")))
	if err != nil {
		return err
	}
	defer func() { _ = first.Disconnect(context.Background()) }()
	admin := first.Database("admin")
	var members bson.A
	for i, m := range e.Members {
		// Only the first may be elected while users are created through the localhost exception.
		members = append(members, bson.D{{Key: "_id", Value: i}, {Key: "host", Value: m}, {Key: "priority", Value: 1 - min(i, 1)}})
	}
	config := bson.D{{Key: "_id", Value: "rs0"}, {Key: "version", Value: 1}, {Key: "members", Value: members},
		{Key: "settings", Value: bson.D{{Key: "electionTimeoutMillis", Value: 2000}, {Key: "heartbeatIntervalMillis", Value: 500}}}}
	if err := admin.RunCommand(ctx, bson.D{{Key: "replSetInitiate", Value: config}}).Err(); err != nil {
		return err
	}
	if err := retry(ctx, func() error {
		return admin.RunCommand(ctx, bson.D{{Key: "createUser", Value: "root"}, {Key: "pwd", Value: rootPassword}, {Key: "roles", Value: bson.A{"root"}}}).Err()
	}); err != nil {
		return err
	}
	if e.Root, err = mongo.Connect(options.Client().ApplyURI(e.uri("root:"+rootPassword+"@", strings.Join(e.Members, ","), "replicaSet=rs0"))); err != nil {
		return err
	}
	for _, m := range members {
		m.(bson.D)[2].Value = 1
	}
	config[1].Value = 2
	if err := e.Admin(ctx, bson.D{{Key: "replSetReconfig", Value: config}}); err != nil {
		return err
	}
	docs := make([]any, Documents)
	for i := range docs {
		docs[i] = bson.D{{Key: "_id", Value: i}, {Key: "pad", Value: strings.Repeat("x", 1000)}}
	}
	if _, err := e.Root.Database("orders").Collection("items").InsertMany(ctx, docs); err != nil {
		return err
	}
	for _, db := range []string{"catalog", Hidden} {
		if _, err := e.Root.Database(db).Collection("items").InsertOne(ctx, bson.D{{Key: "_id", Value: 0}}); err != nil {
			return err
		}
	}
	script, err := os.ReadFile(RepoFile("examples/mongodb-setup.js"))
	if err != nil {
		return err
	}
	out, err := e.Mongosh(ctx, e.uri("root:"+rootPassword+"@", strings.Join(e.Members, ","), "replicaSet=rs0"), string(script))
	if err != nil {
		return fmt.Errorf("examples/mongodb-setup.js: %w: %s", err, out)
	}
	return e.Synced(ctx)
}

// Synced waits until every secondary has the primary's last write.
func (e *Env) Synced(ctx context.Context) error {
	_, err := e.Root.Database(Hidden).Collection("sync", options.Collection().SetWriteConcern(&writeconcern.WriteConcern{W: 3})).InsertOne(ctx, bson.D{})
	return err
}

func retry(ctx context.Context, f func() error) error {
	for {
		err := f()
		if err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// Admin runs cmd on the primary as root.
func (e *Env) Admin(ctx context.Context, cmd bson.D) error {
	return e.Root.Database("admin").RunCommand(ctx, cmd).Err()
}

// Direct is a root client of one member.
func (e *Env) Direct(member string) (*mongo.Client, error) {
	return mongo.Connect(options.Client().ApplyURI(e.uri("root:"+rootPassword+"@", member, "directConnection=true&readPreference=primaryPreferred")))
}

// Primary is the member that takes writes now.
func (e *Env) Primary(ctx context.Context) (string, error) {
	var hello struct{ Me string }
	err := e.Root.Database("admin").RunCommand(ctx, bson.D{{Key: "hello", Value: 1}}).Decode(&hello)
	return hello.Me, err
}

// Mongosh runs script with the image's mongosh, inside a member's container on the host's network.
func (e *Env) Mongosh(ctx context.Context, uri, script string) (string, error) {
	uri = strings.ReplaceAll(uri, e.CertFile, "/server.pem")
	return e.Exec(ctx, "mongosh", "--quiet", "--norc", uri, "--eval", script)
}

// Exec runs a command in the first member's container and returns its output; a non-zero exit is an error.
func (e *Env) Exec(ctx context.Context, cmd ...string) (string, error) {
	code, r, err := e.containers[0].Exec(ctx, cmd, exec.Multiplexed())
	if err != nil {
		return "", err
	}
	out, _ := io.ReadAll(r)
	if code != 0 {
		return string(out), fmt.Errorf("exit code %d", code)
	}
	return string(out), nil
}

// Signal sends a signal such as STOP or CONT to member's mongod.
func (e *Env) Signal(ctx context.Context, member, signal string) error {
	id := e.containers[slices.Index(e.Members, member)].GetContainerID()
	if out, err := osexec.CommandContext(ctx, "docker", "kill", "--signal="+signal, id).CombinedOutput(); err != nil {
		return fmt.Errorf("%w: %s", err, out)
	}
	return nil
}

// Credentials writes a credentials file with the logins of examples/mongodb-setup.js; change may
// edit it first.
func (e *Env) Credentials(path string, change func(users map[string]map[string]string)) error {
	users := map[string]map[string]string{"read": {"username": "mongoauth-read", "password": "example-read-password"}}
	for _, db := range Databases {
		users["write:"+db] = map[string]string{"username": "mongoauth-write-" + db, "password": "example-write-" + db + "-password"}
	}
	if change != nil {
		change(users)
	}
	b, err := json.Marshal(map[string]any{"databases": Databases, "users": users})
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}

// ClientTLS trusts the test certificate, which serve and the members share.
func (e *Env) ClientTLS() *tls.Config { return &tls.Config{RootCAs: e.Roots, ServerName: "localhost"} }

// WriteCert writes a self-signed certificate for localhost and 127.0.0.1 into dir.
func WriteCert(dir string) (certFile, keyFile string, err error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", "", err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		IsCA: true, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return "", "", err
	}
	certFile, keyFile = filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return "", "", err
	}
	return certFile, keyFile, os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}), 0o644)
}
