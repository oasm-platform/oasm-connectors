module github.com/oasm-platform/oasm-connectors/screenshot/obscura

go 1.26.0

require (
	github.com/coder/websocket v1.8.17
	github.com/oasm-platform/oasm-connectors/sdk v0.0.0
	golang.org/x/net v0.62.0
)

require (
	golang.org/x/sys v0.49.0 // indirect
	golang.org/x/text v0.44.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20260817212433-ac3dfec99bb1 // indirect
	google.golang.org/grpc v1.85.0 // indirect
	google.golang.org/protobuf v1.36.12 // indirect
)

replace github.com/oasm-platform/oasm-connectors/sdk => ../../sdk
