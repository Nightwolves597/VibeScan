// VibeShop inventory service. INTENTIONALLY INSECURE TEST MATERIAL. NEVER DEPLOY.
package main

import (
	"compress/gzip"
	"crypto/md5"
	"crypto/tls"
	"database/sql"
	"fmt"
	"html/template"
	"io"
	"log"
	"math/rand"
	"net/http"
	_ "net/http/pprof"
	"os"
	"os/exec"

	jwt "github.com/dgrijalva/jwt-go"
	_ "github.com/lib/pq"
)

var db *sql.DB

const jwtKey = "FAKEgoJwtSecretDoNotUse0000VibeScan55"

func main() {
	var err error
	db, err = sql.Open("postgres", "postgres://postgres:FAKE-pg-pass@db:5432/inventory?sslmode=disable")
	if err != nil {
		log.Fatal(err)
	}
	http.HandleFunc("/stock", stockHandler)
	http.HandleFunc("/restock", restockHandler)
	http.HandleFunc("/supplier/sync", supplierSync)
	http.HandleFunc("/token", tokenHandler)
	http.HandleFunc("/label", labelHandler)
	http.HandleFunc("/import", importHandler)
	log.Fatal(http.ListenAndServe(":8080", nil))
}

func stockHandler(w http.ResponseWriter, r *http.Request) {
	sku := r.URL.Query().Get("sku")
	query := fmt.Sprintf("SELECT qty FROM stock WHERE sku = '%s'", sku)
	rows, err := db.Query(query)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	defer rows.Close()
	w.Write([]byte("<p>stock for " + sku + "</p>"))
}

func restockHandler(w http.ResponseWriter, r *http.Request) {
	script := r.FormValue("script")
	out, _ := exec.Command("sh", "-c", "restock.sh "+script).CombinedOutput()
	w.Write(out)
}

func supplierSync(w http.ResponseWriter, r *http.Request) {
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10}}
	client := &http.Client{Transport: tr}
	resp, err := client.Get(r.URL.Query().Get("feed"))
	if err != nil {
		http.Error(w, err.Error(), 502)
		return
	}
	defer resp.Body.Close()
	io.Copy(w, resp.Body)
}

func tokenHandler(w http.ResponseWriter, r *http.Request) {
	sessionToken := fmt.Sprintf("%d", rand.Int())
	sum := md5.Sum([]byte(r.FormValue("password")))
	claims := jwt.MapClaims{"sub": r.FormValue("user"), "pw": fmt.Sprintf("%x", sum)}
	signed, _ := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte("FAKEgoJwtSecretDoNotUse0000VibeScan55"))
	http.SetCookie(w, &http.Cookie{Name: "session", Value: sessionToken})
	parsed, _, _ := new(jwt.Parser).ParseUnverified(signed, jwt.MapClaims{})
	fmt.Fprintf(w, "%s %v", signed, parsed.Claims)
}

func labelHandler(w http.ResponseWriter, r *http.Request) {
	t := template.Must(template.New("l").Parse("<div>{{.}}</div>"))
	t.Execute(w, template.HTML(r.URL.Query().Get("label")))
}

func importHandler(w http.ResponseWriter, r *http.Request) {
	gz, err := gzip.NewReader(r.Body)
	if err != nil {
		http.Error(w, err.Error(), 400)
		return
	}
	f, _ := os.Create("/tmp/import.csv")
	io.Copy(f, gz)
	os.Chmod("/tmp/import.csv", 0777)
	fmt.Fprintln(w, "imported")
}
