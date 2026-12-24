// Go net/http server of the unsupported fixture (VibeScan golden fixture). Never run it.
package main

import "net/http"

func main() {
	http.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	})
	http.ListenAndServe(":8080", nil)
}
