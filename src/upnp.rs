//! Minimal UPnP IGD (Internet Gateway Device) client.
//!
//! Discovers UPnP-enabled routers on the local network and adds port mappings.
//! Uses raw UDP (SSDP) and TCP (HTTP/SOAP) — no external HTTP dependencies.
//!
//! Protocol flow:
//! 1. SSDP M-SEARCH → find IGD device location
//! 2. HTTP GET device description → find WANIPConnection service URL
//! 3. SOAP AddPortMapping → map external port to internal IP:port
//! 4. SOAP GetExternalIPAddress → learn public IP

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum UpnpError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("no UPnP IGD found on network")]
    NoGateway,
    #[error("timeout during UPnP discovery")]
    Timeout,
    #[error("invalid response: {0}")]
    InvalidResponse(String),
    #[error("SOAP error: {0}")]
    SoapError(String),
    #[error("XML parse error: {0}")]
    XmlError(String),
}

const SSDP_ADDR: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(239, 255, 255, 250)), 1900);
const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(3);
const HTTP_TIMEOUT: Duration = Duration::from_secs(5);

/// A discovered UPnP IGD device.
#[derive(Debug, Clone)]
pub struct IgdDevice {
    /// URL of the device description document
    pub location: String,
    /// URL of the WANIPConnection or WANPPPConnection control endpoint
    pub control_url: String,
    /// Service type (WANIPConnection or WANPPPConnection)
    pub service_type: String,
    /// Base URL for resolving relative control URLs
    pub base_url: String,
}

/// Discover a UPnP IGD on the local network via SSDP.
pub async fn discover() -> Result<IgdDevice, UpnpError> {
    let socket = UdpSocket::bind("0.0.0.0:0").await?;

    // SSDP M-SEARCH for Internet Gateway Device
    let msg = concat!(
        "M-SEARCH * HTTP/1.1\r\n",
        "HOST: 239.255.255.250:1900\r\n",
        "MAN: \"ssdp:discover\"\r\n",
        "MX: 2\r\n",
        "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n",
        "\r\n"
    );

    socket.send_to(msg.as_bytes(), SSDP_ADDR).await?;

    // Wait for response
    let mut buf = [0u8; 4096];
    let response = tokio::time::timeout(DISCOVERY_TIMEOUT, async {
        loop {
            let (len, _addr) = socket.recv_from(&mut buf).await?;
            let text = String::from_utf8_lossy(&buf[..len]);
            // Check if this is a valid IGD response
            if text.contains("InternetGatewayDevice") || text.contains("WANIPConnection") || text.contains("WANPPPConnection") {
                return Ok(text.to_string());
            }
        }
    }).await;

    let response = match response {
        Ok(Ok(text)) => text,
        Ok(Err(e)) => return Err(UpnpError::Io(e)),
        Err(_) => return Err(UpnpError::NoGateway),
    };

    // Parse LOCATION header
    let location = parse_header(&response, "LOCATION")
        .ok_or_else(|| UpnpError::InvalidResponse("no LOCATION header".into()))?;

    // Fetch and parse device description
    let device = fetch_device_description(&location).await?;
    Ok(device)
}

/// Parse a header value from an HTTP-like response.
fn parse_header(response: &str, name: &str) -> Option<String> {
    let name_lower = name.to_lowercase();
    for line in response.lines() {
        if let Some(colon) = line.find(':') {
            let key = line[..colon].trim().to_lowercase();
            if key == name_lower {
                return Some(line[colon + 1..].trim().to_string());
            }
        }
    }
    None
}

/// Fetch and parse the device description XML to find the WAN connection service.
async fn fetch_device_description(location: &str) -> Result<IgdDevice, UpnpError> {
    let (host, port, path) = parse_url(location)?;
    let body = http_get(&host, port, &path).await?;

    // Parse XML to find WANIPConnection or WANPPPConnection service
    // Look for serviceType containing WANIPConnection or WANPPPConnection
    // and the corresponding controlURL

    let (service_type, control_path) = parse_wan_service(&body)?;

    // Resolve control URL relative to location
    let base_url = format!("http://{}:{}", host, port);
    let control_url = if control_path.starts_with("http") {
        control_path
    } else {
        format!("{}{}", base_url, control_path)
    };

    Ok(IgdDevice {
        location: location.to_string(),
        control_url,
        service_type,
        base_url,
    })
}

/// Parse URL into (host, port, path).
fn parse_url(url: &str) -> Result<(String, u16, String), UpnpError> {
    let url = url.strip_prefix("http://").unwrap_or(url);
    let (host_port, path) = match url.find('/') {
        Some(idx) => (&url[..idx], &url[idx..]),
        None => (url, "/"),
    };
    let (host, port) = match host_port.find(':') {
        Some(idx) => (
            host_port[..idx].to_string(),
            host_port[idx + 1..].parse().unwrap_or(80),
        ),
        None => (host_port.to_string(), 80),
    };
    Ok((host, port, path.to_string()))
}

/// Extract WAN connection service info from device description XML.
fn parse_wan_service(xml: &str) -> Result<(String, String), UpnpError> {
    // Simple XML parsing: look for serviceType and controlURL within the same <service> block
    // that contains WANIPConnection or WANPPPConnection

    let mut current_service_type = String::new();
    let mut current_control_url = String::new();
    let mut in_service = false;

    for line in xml.lines() {
        let line = line.trim();

        if line.contains("<service>") {
            in_service = true;
            current_service_type.clear();
            current_control_url.clear();
        } else if line.contains("</service>") {
            if current_service_type.contains("WANIPConnection") || current_service_type.contains("WANPPPConnection") {
                if !current_control_url.is_empty() {
                    return Ok((current_service_type, current_control_url));
                }
            }
            in_service = false;
        } else if in_service {
            if line.contains("<serviceType>") {
                current_service_type = extract_xml_value(line, "serviceType");
            } else if line.contains("<controlURL>") {
                current_control_url = extract_xml_value(line, "controlURL");
            }
        }
    }

    Err(UpnpError::InvalidResponse("no WAN connection service found".into()))
}

/// Extract text content from a simple XML element on one line.
fn extract_xml_value(line: &str, tag: &str) -> String {
    let open = format!("<{}>", tag);
    let close = format!("</{}>", tag);
    if let Some(start) = line.find(&open) {
        let start = start + open.len();
        if let Some(end) = line[start..].find(&close) {
            return line[start..start + end].trim().to_string();
        }
    }
    String::new()
}

/// Simple HTTP GET request.
async fn http_get(host: &str, port: u16, path: &str) -> Result<String, UpnpError> {
    let addr = format!("{}:{}", host, port);
    let mut stream = tokio::time::timeout(HTTP_TIMEOUT, TcpStream::connect(&addr))
        .await
        .map_err(|_| UpnpError::Timeout)??;

    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}:{}\r\nConnection: close\r\n\r\n",
        path, host, port
    );
    stream.write_all(request.as_bytes()).await?;

    let mut response = Vec::new();
    tokio::time::timeout(HTTP_TIMEOUT, stream.read_to_end(&mut response))
        .await
        .map_err(|_| UpnpError::Timeout)??;

    let text = String::from_utf8_lossy(&response);
    // Strip HTTP headers, return body
    if let Some(body_start) = text.find("\r\n\r\n") {
        Ok(text[body_start + 4..].to_string())
    } else {
        Ok(text.to_string())
    }
}

/// Send a SOAP request to the IGD control URL.
async fn soap_request(
    device: &IgdDevice,
    action: &str,
    args: &[(&str, &str)],
) -> Result<String, UpnpError> {
    let (host, port, path) = parse_url(&device.control_url)?;

    // Build SOAP body
    let mut args_xml = String::new();
    for (key, value) in args {
        args_xml.push_str(&format!("<{}>{}</{}>\n", key, value, key));
    }

    let body = format!(
        concat!(
            "<?xml version=\"1.0\"?>\n",
            "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" ",
            "s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\n",
            "<s:Body>\n",
            "<u:{} xmlns:u=\"{}\">\n",
            "{}</u:{}>\n",
            "</s:Body>\n",
            "</s:Envelope>"
        ),
        action, device.service_type, args_xml, action
    );

    let addr = format!("{}:{}", host, port);
    let mut stream = tokio::time::timeout(HTTP_TIMEOUT, TcpStream::connect(&addr))
        .await
        .map_err(|_| UpnpError::Timeout)??;

    let request = format!(
        concat!(
            "POST {} HTTP/1.1\r\n",
            "Host: {}:{}\r\n",
            "Content-Type: text/xml; charset=\"utf-8\"\r\n",
            "SOAPAction: \"{}#{}\"\r\n",
            "Content-Length: {}\r\n",
            "Connection: close\r\n",
            "\r\n",
            "{}"
        ),
        path, host, port, device.service_type, action, body.len(), body
    );

    stream.write_all(request.as_bytes()).await?;

    let mut response = Vec::new();
    tokio::time::timeout(HTTP_TIMEOUT, stream.read_to_end(&mut response))
        .await
        .map_err(|_| UpnpError::Timeout)??;

    let text = String::from_utf8_lossy(&response);

    // Check for SOAP fault
    if text.contains("Fault") || text.contains("errorCode") {
        return Err(UpnpError::SoapError(text.to_string()));
    }

    // Return body
    if let Some(body_start) = text.find("\r\n\r\n") {
        Ok(text[body_start + 4..].to_string())
    } else {
        Ok(text.to_string())
    }
}

/// Add a UPnP port mapping.
///
/// Maps `external_port` on the router to `internal_ip:internal_port` on the local machine.
/// `lease_duration` is in seconds (0 = permanent).
pub async fn add_port_mapping(
    device: &IgdDevice,
    external_port: u16,
    internal_ip: Ipv4Addr,
    internal_port: u16,
    protocol: &str,
    lease_duration: u32,
    description: &str,
) -> Result<(), UpnpError> {
    let args = [
        ("NewRemoteHost", ""),
        ("NewExternalPort", &external_port.to_string()),
        ("NewProtocol", protocol),
        ("NewInternalPort", &internal_port.to_string()),
        ("NewInternalClient", &internal_ip.to_string()),
        ("NewEnabled", "1"),
        ("NewPortMappingDescription", description),
        ("NewLeaseDuration", &lease_duration.to_string()),
    ];

    // Convert to owned strings for the async call
    let args_owned: Vec<(String, String)> = args.iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    let args_ref: Vec<(&str, &str)> = args_owned.iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();

    soap_request(device, "AddPortMapping", &args_ref).await?;
    Ok(())
}

/// Get the external (public) IP address from the IGD.
pub async fn get_external_ip(device: &IgdDevice) -> Result<Ipv4Addr, UpnpError> {
    let response = soap_request(device, "GetExternalIPAddress", &[]).await?;

    // Parse NewExternalIPAddress from response
    if let Some(start) = response.find("<NewExternalIPAddress>") {
        let start = start + "<NewExternalIPAddress>".len();
        if let Some(end) = response[start..].find("</NewExternalIPAddress>") {
            let ip_str = &response[start..start + end];
            return ip_str.trim().parse()
                .map_err(|_| UpnpError::InvalidResponse(format!("invalid IP: {}", ip_str)));
        }
    }

    Err(UpnpError::InvalidResponse("no external IP in response".into()))
}

/// Delete a UPnP port mapping.
pub async fn delete_port_mapping(
    device: &IgdDevice,
    external_port: u16,
    protocol: &str,
) -> Result<(), UpnpError> {
    let port_str = external_port.to_string();
    let args = [
        ("NewRemoteHost", ""),
        ("NewExternalPort", port_str.as_str()),
        ("NewProtocol", protocol),
    ];
    soap_request(device, "DeletePortMapping", &args).await?;
    Ok(())
}

/// Try to discover a UPnP IGD and map a port. Returns the device and external IP on success.
///
/// This is a convenience function that combines discovery + mapping.
pub async fn try_map_port(
    internal_port: u16,
    local_ip: Ipv4Addr,
    lease_duration: u32,
) -> Result<(IgdDevice, Ipv4Addr), UpnpError> {
    let device = discover().await?;
    let external_ip = get_external_ip(&device).await?;

    add_port_mapping(
        &device,
        internal_port,
        local_ip,
        internal_port,
        "UDP",
        lease_duration,
        "connettilo",
    ).await?;

    Ok((device, external_ip))
}