from flask import Flask, render_template, request
import recon

app = Flask(__name__)

@app.route("/")
def home():
    return render_template("index.html")


@app.route("/scan", methods=["POST"])
def scan():
    domain = request.form["domain"]

    basic = recon.basic_info(domain)
    whois_data = recon.whois_lookup(domain)
    dns_data = recon.dns_records(domain)
    subs = recon.subdomain_scan(domain)
    ports = recon.port_scan(domain)

    return render_template(
        "result.html",
        domain=domain,
        basic=basic,
        whois_data=whois_data,
        dns_data=dns_data,
        subs=subs,
        ports=ports
    )


if __name__ == "__main__":
    app.run(debug=True)
