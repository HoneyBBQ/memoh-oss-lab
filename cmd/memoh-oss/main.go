package main

import (
	"context"
	"fmt"

	"github.com/felinics/memoh/v2/bootstrap"
)

func main() {
	app := bootstrap.Assemble(bootstrap.Extension{})
	id, err := app.CreateTeam(context.Background(), "usr_oss", "selfhosted")
	if err != nil {
		panic(err)
	}
	fmt.Printf("edition=%s team=%s\n", app.Edition, id)
}
