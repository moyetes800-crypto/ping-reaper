import UIKit
import WebKit

@main
final class AppDelegate: UIResponder, UIApplicationDelegate {
    var window: UIWindow?

    func application(_ application: UIApplication, didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?) -> Bool {
        let win = UIWindow(frame: UIScreen.main.bounds)
        win.backgroundColor = UIColor(red: 0.027, green: 0.043, blue: 0.078, alpha: 1.0)
        win.rootViewController = MainViewController()
        win.makeKeyAndVisible()
        self.window = win
        return true
    }
}

final class MainViewController: UIViewController, WKScriptMessageHandlerWithReply {
    private let routerService = RouterService()
    private var webView: WKWebView!

    override var preferredStatusBarStyle: UIStatusBarStyle { .lightContent }

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = UIColor(red: 0.027, green: 0.043, blue: 0.078, alpha: 1.0)

        let ucc = WKUserContentController()
        ucc.addScriptMessageHandler(self, contentWorld: .page, name: "iosApi")

        let cfg = WKWebViewConfiguration()
        cfg.userContentController = ucc
        cfg.allowsInlineMediaPlayback = true

        webView = WKWebView(frame: view.bounds, configuration: cfg)
        webView.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        webView.isOpaque = false
        webView.backgroundColor = view.backgroundColor
        webView.scrollView.backgroundColor = view.backgroundColor
        webView.scrollView.contentInsetAdjustmentBehavior = .never
        view.addSubview(webView)

        if let htmlUrl = Bundle.main.url(forResource: "index", withExtension: "html", subdirectory: "WebAssets")
            ?? Bundle.main.url(forResource: "index", withExtension: "html") {
            webView.loadFileURL(htmlUrl, allowingReadAccessTo: htmlUrl.deletingLastPathComponent())
        }
    }

    func userContentController(_ userContentController: WKUserContentController,
                               didReceive message: WKScriptMessage,
                               replyHandler: @escaping (Any?, String?) -> Void) {
        guard let payload = message.body as? [String: Any],
              let method = payload["method"] as? String,
              let path = payload["path"] as? String else {
            replyHandler(["error": "Solicitud nativa inválida."], nil)
            return
        }
        let body = payload["body"] as? [String: Any]
        DispatchQueue.global(qos: .userInitiated).async {
            do {
                let result = try self.routerService.handleApi(method: method, path: path, body: body)
                DispatchQueue.main.async { replyHandler(result, nil) }
            } catch {
                let msg = error.localizedDescription
                DispatchQueue.main.async { replyHandler(["error": msg], nil) }
            }
        }
    }
}
