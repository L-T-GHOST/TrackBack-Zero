using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using TrackBackZero.Service;

var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(options => options.ServiceName = "TrackBackZero");
builder.Services.AddHostedService<MonitorWorker>();
builder.Build().Run();
