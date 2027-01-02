#import <UIKit/UIKit.h>
#import <UIKit/UIGestureRecognizerSubclass.h>
#import <QuartzCore/QuartzCore.h>
#import <objc/runtime.h>
#include <cstring>
#include <cstdlib>
#include <cmath>
#include <vector>
#include <string>
#include <chrono>
#include <unistd.h>
#include "../core/config.h"
#include "../core/config_persist.h"
#include "../core/ue4_world.h"
#include "../core/ue4_names.h"
#include "../features/features.h"
#include "../features/blink.h"
#include "../features/backtrack.h"
#include "../features/autoheal.h"
#include "../features/skin_tables.h"
#include "../../offsets.h"
#include "../antiban/antiban.h"
#include "../antiban/hook_log.h"

// Pure synthetic touch proxy injected directly into UE4's FIOSView
// (zero UIKit method swizzling, zero ProcessEvent controller calls).
@interface CADisplayTouchProxy : NSObject
@property (nonatomic, assign) CGPoint location;
@property (nonatomic, assign) CGPoint prevLocation;
@property (nonatomic, assign) UITouchPhase phase;
@property (nonatomic, assign) NSTimeInterval timestamp;
@property (nonatomic, assign) CGFloat force;
@property (nonatomic, weak) UIView *view;
@end

@implementation CADisplayTouchProxy
- (CGPoint)locationInView:(UIView *)view {
    if (!view || view == _view || !_view) return _location;
    return [_view convertPoint:_location toView:view];
}
- (CGPoint)previousLocationInView:(UIView *)view {
    if (!view || view == _view || !_view) return _prevLocation;
    return [_view convertPoint:_prevLocation toView:view];
}
- (CGFloat)maximumPossibleForce { return 0.0f; }
- (NSUInteger)tapCount { return 1; }
- (UITouchType)type { return UITouchTypeDirect; }
- (UIWindow *)window { return _view.window; }
@end

static bool g_hasRealCamTouch = false;
static std::vector<CGPoint> g_activeRealTouches;
static __weak UIView *g_iosView = nil;
static CADisplayTouchProxy *g_synthTouch = nil;
static bool g_synthActive = false;
static CGPoint g_synthAnchor = {0, 0};
static int g_synthIdleFrames = 0;
static CADisplayTouchProxy *g_trigTouch = nil;
static bool g_trigDown = false;
static NSTimeInterval g_trigDownAt = 0.0;
static NSTimeInterval g_trigNextTapAt = 0.0;

// Passive UIGestureRecognizer: observes real touch positions without swizzling UIApplication
@interface CADisplayTouchObserver : UIGestureRecognizer <UIGestureRecognizerDelegate>
@end

@implementation CADisplayTouchObserver
- (instancetype)init {
    if ((self = [super initWithTarget:nil action:nil])) {
        self.cancelsTouchesInView = NO;
        self.delaysTouchesBegan = NO;
        self.delaysTouchesEnded = NO;
        self.delegate = self;
    }
    return self;
}
- (BOOL)gestureRecognizer:(UIGestureRecognizer *)g shouldRecognizeSimultaneouslyWithGestureRecognizer:(UIGestureRecognizer *)other {
    return YES;
}
- (BOOL)canPreventGestureRecognizer:(UIGestureRecognizer *)prevented { return NO; }
- (BOOL)canBePreventedByGestureRecognizer:(UIGestureRecognizer *)preventing { return NO; }
- (void)updateFromEvent:(UIEvent *)event {
    g_activeRealTouches.clear();
    bool anyCam = false;
    UIView *v = self.view;
    float minX = (Config::Get().custom.touchZone == 1 || !v) ? -1.0f : (v.bounds.size.width * 0.45f);
    for (UITouch *t in [event allTouches]) {
        if (t.phase == UITouchPhaseBegan || t.phase == UITouchPhaseMoved || t.phase == UITouchPhaseStationary) {
            CGPoint pt = v ? [t locationInView:v] : CGPointZero;
            g_activeRealTouches.push_back(pt);
            if (pt.x >= minX) anyCam = true;
        }
    }
    g_hasRealCamTouch = anyCam;
}
- (void)touchesBegan:(NSSet<UITouch *> *)touches withEvent:(UIEvent *)event { [self updateFromEvent:event]; }
- (void)touchesMoved:(NSSet<UITouch *> *)touches withEvent:(UIEvent *)event { [self updateFromEvent:event]; }
- (void)touchesEnded:(NSSet<UITouch *> *)touches withEvent:(UIEvent *)event { [self updateFromEvent:event]; }
- (void)touchesCancelled:(NSSet<UITouch *> *)touches withEvent:(UIEvent *)event { [self updateFromEvent:event]; }
@end

static UIView* FindIOSViewRecursive(UIView *v, Class iosViewCls);

static bool IsUsableGameWindow(UIWindow *w) {
    if (!w || w.hidden || w.alpha < 0.01f) return false;
    if (w.bounds.size.width < 100.0f || w.bounds.size.height < 100.0f) return false;
    NSString *clsName = NSStringFromClass([w class]);
    if (clsName && ([clsName containsString:@"TextEffects"] || [clsName containsString:@"RemoteKeyboard"] || [clsName containsString:@"StatusBar"])) {
        return false;
    }
    return true;
}

static UIWindow* FindActiveKeyWindow() {
    UIApplication *app = [UIApplication sharedApplication];
    if (!app) return nil;

    // 1) Prefer window directly hosting UE4's FIOSView (guaranteed live game window!)
    Class iosViewCls = NSClassFromString(@"FIOSView");
    UIWindow *bestKey = nil;
    UIWindow *bestFallback = nil;

    for (UIScene *scene in app.connectedScenes) {
        if (![scene isKindOfClass:[UIWindowScene class]]) continue;
        UIWindowScene *ws = (UIWindowScene *)scene;
        bool activeScene = (ws.activationState == UISceneActivationStateForegroundActive ||
                            ws.activationState == UISceneActivationStateForegroundInactive);
        for (UIWindow *w in ws.windows) {
            if (!IsUsableGameWindow(w)) continue;
            if (iosViewCls && FindIOSViewRecursive(w, iosViewCls)) return w;
            if (w.isKeyWindow && (activeScene || !bestKey)) bestKey = w;
            if (!bestFallback && activeScene && w.rootViewController) bestFallback = w;
            else if (!bestFallback) bestFallback = w;
        }
    }

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    for (UIWindow *w in app.windows) {
        if (!IsUsableGameWindow(w)) continue;
        if (iosViewCls && FindIOSViewRecursive(w, iosViewCls)) return w;
        if (w.isKeyWindow && !bestKey) bestKey = w;
        if (!bestFallback) bestFallback = w;
    }
    if (!bestKey && IsUsableGameWindow(app.keyWindow)) bestKey = app.keyWindow;
#pragma clang diagnostic pop

    return bestKey ?: bestFallback;
}

static UIView* FindIOSViewRecursive(UIView *v, Class iosViewCls) {
    if (!v) return nil;
    if (iosViewCls && [v isKindOfClass:iosViewCls]) return v;
    for (UIView *sub in v.subviews) {
        if (UIView *found = FindIOSViewRecursive(sub, iosViewCls)) return found;
    }
    return nil;
}

static UIView* FindGameIOSView() {
    UIView *v = g_iosView;
    if (v && v.window) return v;
    Class cls = NSClassFromString(@"FIOSView");
    UIWindow *win = FindActiveKeyWindow();
    if (!cls || !win) return nil;
    v = FindIOSViewRecursive(win, cls);
    if (v) g_iosView = v;
    return v;
}

static void EndSyntheticTouch() {
    if (!g_synthActive || !g_synthTouch) return;
    UIView *iosView = FindGameIOSView();
    g_synthTouch.phase = UITouchPhaseEnded;
    g_synthTouch.timestamp = [[NSProcessInfo processInfo] systemUptime];
    if (iosView) {
        [iosView touchesEnded:[NSSet setWithObject:(UITouch *)g_synthTouch] withEvent:nil];
    }
    g_synthActive = false;
    g_synthIdleFrames = 0;
}

static CGPoint PickClearAnchor(float screenW, float screenH) {
    static const float kCandidates[4][2] = {
        { 0.62f, 0.36f },
        { 0.56f, 0.28f },
        { 0.72f, 0.34f },
        { 0.64f, 0.48f }
    };
    CGPoint best = CGPointMake(screenW * 0.62f, screenH * 0.36f);
    float bestMinDist = -1.0f;
    for (int i = 0; i < 4; ++i) {
        float cx = screenW * kCandidates[i][0];
        float cy = screenH * kCandidates[i][1];
        float minDist = 1e9f;
        for (const CGPoint& rt : g_activeRealTouches) {
            float d = std::hypotf(cx - rt.x, cy - rt.y);
            if (d < minDist) minDist = d;
        }
        if (minDist > bestMinDist) {
            bestMinDist = minDist;
            best = CGPointMake(cx, cy);
        }
        if (minDist >= 65.0f) break;
    }
    float jx = (float)((int)(arc4random_uniform(17)) - 8);
    float jy = (float)((int)(arc4random_uniform(17)) - 8);
    return CGPointMake(best.x + jx, best.y + jy);
}

static void StepSyntheticTouch(float dx, float dy, float screenW, float screenH) {
    UIView *iosView = FindGameIOSView();
    if (!iosView) return;
    if (!g_synthTouch) g_synthTouch = [[CADisplayTouchProxy alloc] init];

    NSTimeInterval now = [[NSProcessInfo processInfo] systemUptime];
    float minX = screenW * 0.42f, maxX = screenW * 0.84f;
    float minY = screenH * 0.16f, maxY = screenH * 0.68f;

    auto startAnchor = [&]() {
        g_synthAnchor = PickClearAnchor(screenW, screenH);
        g_synthTouch.view = iosView;
        g_synthTouch.location = g_synthAnchor;
        g_synthTouch.prevLocation = g_synthAnchor;
        g_synthTouch.force = 0.0f;
        g_synthTouch.phase = UITouchPhaseBegan;
        g_synthTouch.timestamp = now;
        [iosView touchesBegan:[NSSet setWithObject:(UITouch *)g_synthTouch] withEvent:nil];
        g_synthActive = true;
    };

    if (!g_synthActive) {
        startAnchor();
    } else {
        CGPoint nextPt = CGPointMake(g_synthTouch.location.x + dx, g_synthTouch.location.y + dy);
        float drift = std::hypotf(nextPt.x - g_synthAnchor.x, nextPt.y - g_synthAnchor.y);
        if (drift > 110.0f || nextPt.x < minX || nextPt.x > maxX || nextPt.y < minY || nextPt.y > maxY) {
            EndSyntheticTouch();
            startAnchor();
        }
    }

    g_synthTouch.prevLocation = g_synthTouch.location;
    g_synthTouch.location = CGPointMake(g_synthTouch.location.x + dx, g_synthTouch.location.y + dy);
    g_synthTouch.phase = UITouchPhaseMoved;
    g_synthTouch.timestamp = (now > g_synthTouch.timestamp) ? now : (g_synthTouch.timestamp + 0.001);
    [iosView touchesMoved:[NSSet setWithObject:(UITouch *)g_synthTouch] withEvent:nil];
    g_synthIdleFrames = 0;
}

static void EndTriggerTap() {
    if (!g_trigDown || !g_trigTouch) return;
    UIView *iosView = FindGameIOSView();
    NSTimeInterval now = [[NSProcessInfo processInfo] systemUptime];
    g_trigTouch.phase = UITouchPhaseEnded;
    g_trigTouch.timestamp = (now > g_trigTouch.timestamp) ? now : (g_trigTouch.timestamp + 0.001);
    if (iosView) {
        [iosView touchesEnded:[NSSet setWithObject:(UITouch *)g_trigTouch] withEvent:nil];
    }
    g_trigDown = false;
}

static void StepTriggerTap(const Features::TriggerDecision& td, UIView *overlayView,
                           float screenW, float screenH, bool panelVisible) {
    UIView *iosView = FindGameIOSView();
    NSTimeInterval now = [[NSProcessInfo processInfo] systemUptime];
    if (g_trigDown) {
        // Hold ~28ms (2 frames at 60Hz) so FIOSView/UE4 Slate registers press + release cleanly.
        if (panelVisible || !td.armed || (now - g_trigDownAt) >= 0.028) {
            EndTriggerTap();
        }
        return;
    }
    if (!iosView || panelVisible || !td.wantTap || now < g_trigNextTapAt) return;
    if (!g_trigTouch) g_trigTouch = [[CADisplayTouchProxy alloc] init];

    const auto& tr = Config::Get().trigger;
    float bx = tr.fireBtnX * screenW + ((float)((int)arc4random_uniform(71) - 35)) * 0.1f;
    float by = tr.fireBtnY * screenH + ((float)((int)arc4random_uniform(71) - 35)) * 0.1f;
    bx = fmaxf(12.0f, fminf(screenW - 12.0f, bx));
    by = fmaxf(12.0f, fminf(screenH - 12.0f, by));
    CGPoint pt = CGPointMake(bx, by);
    if (overlayView && iosView != overlayView) {
        pt = [overlayView convertPoint:pt toView:iosView];
    }

    g_trigTouch.view = iosView;
    g_trigTouch.location = pt;
    g_trigTouch.prevLocation = pt;
    g_trigTouch.force = 0.0f;
    g_trigTouch.phase = UITouchPhaseBegan;
    g_trigTouch.timestamp = now;
    [iosView touchesBegan:[NSSet setWithObject:(UITouch *)g_trigTouch] withEvent:nil];
    g_trigDown = true;
    g_trigDownAt = now;

    // Humanlike ±12% timing variance around the configured tap interval; keep >= 45ms cycle for 28ms hold.
    double jitter = 0.88 + (static_cast<double>(arc4random_uniform(241)) / 1000.0);
    double intervalSec = (static_cast<double>(td.intervalMs) * 0.001) * jitter;
    if (intervalSec < 0.045) intervalSec = 0.045;
    g_trigNextTapAt = now + intervalSec;
}

static UIColor* ColBgWin()    { return [UIColor colorWithRed:11/255.f green:13/255.f blue:20/255.f alpha:0.96f]; }
static UIColor* ColBgSide()   { return [UIColor colorWithRed:16/255.f green:19/255.f blue:28/255.f alpha:0.98f]; }
static UIColor* ColBgCard()   { return [UIColor colorWithRed:21/255.f green:25/255.f blue:37/255.f alpha:0.96f]; }
static UIColor* ColBgHeader() { return [UIColor colorWithRed:14/255.f green:17/255.f blue:26/255.f alpha:0.99f]; }
static UIColor* ColAccent()   { return [UIColor colorWithRed:88/255.f green:130/255.f blue:255/255.f alpha:1.0f]; }
static UIColor* ColAccentDim(){ return [UIColor colorWithRed:88/255.f green:130/255.f blue:255/255.f alpha:0.15f]; }
static UIColor* ColCyan()     { return [UIColor colorWithRed:42/255.f green:212/255.f blue:224/255.f alpha:1.0f]; }
static UIColor* ColPurple()   { return [UIColor colorWithRed:182/255.f green:108/255.f blue:255/255.f alpha:1.0f]; }
static UIColor* ColOrange()   { return [UIColor colorWithRed:1.0f green:0.56f blue:0.18f alpha:1.0f]; }
static UIColor* ColBorder()   { return [UIColor colorWithWhite:1.0f alpha:0.08f]; }
static UIColor* ColBorderHi() { return [UIColor colorWithRed:88/255.f green:130/255.f blue:255/255.f alpha:0.35f]; }
static UIColor* ColTextMain() { return [UIColor colorWithRed:238/255.f green:241/255.f blue:248/255.f alpha:1.0f]; }
static UIColor* ColTextSub()  { return [UIColor colorWithRed:140/255.f green:148/255.f blue:170/255.f alpha:1.0f]; }

static UIView* ResolveSecureCanvas(UITextField *tf) {
    if (!tf) return nil;
    for (UIView *sub in tf.subviews) {
        NSString *cls = NSStringFromClass([sub class]);
        if (cls && ([cls containsString:@"Canvas"] || [cls containsString:@"TextLayout"])) {
            return sub;
        }
    }
    return tf.subviews.firstObject ?: tf;
}

@interface SecureOverlayField : UITextField
@end

@implementation SecureOverlayField
- (BOOL)canBecomeFirstResponder { return NO; }
- (BOOL)canPerformAction:(SEL)action withSender:(id)sender { return NO; }
- (BOOL)gestureRecognizerShouldBegin:(UIGestureRecognizer *)gestureRecognizer {
    return gestureRecognizer.view != self;
}
- (CGRect)textRectForBounds:(CGRect)bounds { return bounds; }
- (CGRect)editingRectForBounds:(CGRect)bounds { return bounds; }
- (CGRect)placeholderRectForBounds:(CGRect)bounds { return bounds; }
- (void)layoutSubviews {
    [super layoutSubviews];
    for (UIView *sub in self.subviews) {
        sub.frame = self.bounds;
        sub.clipsToBounds = NO;
        sub.hidden = NO;
        sub.alpha = 1.0f;
        sub.userInteractionEnabled = YES;
    }
}
- (UIView *)hitTest:(CGPoint)point withEvent:(UIEvent *)event {
    UIView *hit = [super hitTest:point withEvent:event];
    if (!hit || hit == self) return nil;
    for (UIView *sub in self.subviews) {
        if (hit == sub) return nil;
    }
    return hit;
}
@end

@interface UISceneOverlayHostView : UIView
@property (nonatomic, strong) CADisplayLink *displayLink;
@property (nonatomic, strong) SecureOverlayField *hideRecContainer;
@property (nonatomic, strong) UIView *secureCanvas;
@property (nonatomic, strong) UIView *espCanvas;
@property (nonatomic, strong) CAShapeLayer *espBoxLayer;
@property (nonatomic, strong) CAShapeLayer *espBoxOccLayer;
@property (nonatomic, strong) CAShapeLayer *espLineLayer;
@property (nonatomic, strong) CAShapeLayer *espBoneLayer;
@property (nonatomic, strong) CAShapeLayer *espBoneOccLayer;
@property (nonatomic, strong) CAShapeLayer *espHealthLayer;
@property (nonatomic, strong) CAShapeLayer *espAlertLayer;
@property (nonatomic, strong) CAShapeLayer *aimFovLayer;
@property (nonatomic, strong) CAShapeLayer *blinkLayer;
@property (nonatomic, strong) CAShapeLayer *backtrackLayer;
@property (nonatomic, strong) CAShapeLayer *hitMarkerLayer;
@property (nonatomic, strong) CAShapeLayer *espItemArrowAirdropLayer;
@property (nonatomic, strong) CAShapeLayer *espItemArrowTombLayer;
@property (nonatomic, strong) CAShapeLayer *espItemArrowVehLayer;
@property (nonatomic, strong) UIView *menuPanel;
@property (nonatomic, strong) UIButton *bubbleBtn;
@property (nonatomic, strong) UIButton *blinkBtn;
@property (nonatomic, strong) UIButton *btBtn;
@property (nonatomic, strong) UILabel *enemyCountLabel;
@property (nonatomic, strong) UILabel *zoneInfoLabel;
@property (nonatomic, strong) UILabel *guardStatusLabel;
@property (nonatomic, assign) BOOL blinkVisualOn;
@property (nonatomic, assign) BOOL btVisualOn;
@property (nonatomic, strong) NSMutableArray<UIView *> *tabPages;
@property (nonatomic, strong) NSMutableArray<UIButton *> *tabButtons;
@property (nonatomic, strong) NSMutableArray<UIView *> *tabIndicators;
@property (nonatomic, strong) NSMutableArray<UIScrollView *> *customSubPages;
@property (nonatomic, strong) NSMutableArray<UIButton *> *customSubButtons;
@property (nonatomic, assign) int activeCustomSubTab;
@property (nonatomic, strong) UILabel *blinkMenuStatusLbl;
@property (nonatomic, strong) UIButton *blinkMenuToggleBtn;
@property (nonatomic, strong) UILabel *btMenuStatusLbl;
@property (nonatomic, strong) UIButton *fireMarkerBtn;
@property (nonatomic, assign) BOOL draggingFireMarker;
@property (nonatomic, strong) NSMutableArray<UILabel *> *textPool;
@property (nonatomic, strong) NSMutableArray<UIButton *> *skinPickBtns;
@property (nonatomic, assign) BOOL panelVisible;
@property (nonatomic, assign) uint32_t frameTick;
@property (nonatomic, assign) int prevLblCount;
@property (nonatomic, strong) UILabel *consoleStatsLbl;
@property (nonatomic, strong) UITextView *consoleCountersView;
@property (nonatomic, strong) UITextView *consoleEventsView;
@property (nonatomic, strong) UIButton *consoleFilterBtn;
@property (nonatomic, strong) UIButton *consolePauseBtn;
@property (nonatomic, assign) BOOL consoleActedOnly;
@property (nonatomic, assign) BOOL consolePaused;
@property (nonatomic, assign) uint64_t consoleLastToken;
@property (nonatomic, assign) uint64_t consoleLastSeq;
@end

@implementation UISceneOverlayHostView

- (CAShapeLayer *)makeShapeLayer:(CGColorRef)col width:(CGFloat)w {
    CAShapeLayer *l = [CAShapeLayer layer];
    l.frame = self.bounds;
    l.fillColor = [UIColor clearColor].CGColor;
    l.strokeColor = col;
    l.lineWidth = w;
    l.actions = @{@"path": [NSNull null]};
    [self.espCanvas.layer addSublayer:l];
    return l;
}

- (instancetype)initWithFrame:(CGRect)frame {
    if ((self = [super initWithFrame:frame])) {
        self.backgroundColor = [UIColor clearColor];
        self.userInteractionEnabled = YES;

        // Secure screen-capture shield host + normal host
        _hideRecContainer = [[SecureOverlayField alloc] initWithFrame:self.bounds];
        _hideRecContainer.userInteractionEnabled = YES;
        _hideRecContainer.backgroundColor = [UIColor clearColor];
        _hideRecContainer.borderStyle = UITextBorderStyleNone;
        _hideRecContainer.secureTextEntry = Config::Get().hideRecording;
        [self addSubview:_hideRecContainer];
        [_hideRecContainer setNeedsLayout];
        [_hideRecContainer layoutIfNeeded];

        UIView *secureCanvas = ResolveSecureCanvas(_hideRecContainer) ?: self;
        secureCanvas.frame = _hideRecContainer.bounds;
        secureCanvas.clipsToBounds = NO;
        secureCanvas.userInteractionEnabled = YES;
        _secureCanvas = secureCanvas;
        _espCanvas = [[UIView alloc] initWithFrame:self.bounds];
        _espCanvas.userInteractionEnabled = NO;
        _espCanvas.backgroundColor = [UIColor clearColor];
        [secureCanvas addSubview:_espCanvas];

        _espBoxLayer    = [self makeShapeLayer:[UIColor colorWithRed:0.10f green:0.95f blue:0.42f alpha:0.98f].CGColor width:1.35f];
        _espBoxOccLayer = [self makeShapeLayer:[UIColor colorWithRed:1.00f green:0.22f blue:0.20f alpha:0.92f].CGColor width:1.35f];
        _espLineLayer   = [self makeShapeLayer:[UIColor colorWithRed:1.0f green:1.0f blue:1.0f alpha:0.55f].CGColor width:0.9f];
        _espBoneLayer   = [self makeShapeLayer:[UIColor colorWithRed:0.18f green:1.00f blue:0.50f alpha:0.98f].CGColor width:1.25f];
        _espBoneOccLayer= [self makeShapeLayer:[UIColor colorWithRed:1.00f green:0.35f blue:0.22f alpha:0.90f].CGColor width:1.15f];
        _espHealthLayer = [self makeShapeLayer:[UIColor colorWithRed:0.15f green:0.95f blue:0.35f alpha:0.95f].CGColor width:2.5f];
        _espAlertLayer  = [self makeShapeLayer:[UIColor colorWithRed:1.0f green:0.25f blue:0.22f alpha:0.95f].CGColor width:1.5f];
        _espAlertLayer.fillColor = [UIColor colorWithRed:1.0f green:0.20f blue:0.20f alpha:0.80f].CGColor;
        _aimFovLayer    = [self makeShapeLayer:[UIColor colorWithRed:97/255.f green:124/255.f blue:255/255.f alpha:0.85f].CGColor width:1.1f];
        _blinkLayer     = [self makeShapeLayer:[UIColor colorWithRed:0.15f green:0.95f blue:1.00f alpha:0.92f].CGColor width:2.0f];
        _backtrackLayer = [self makeShapeLayer:[UIColor colorWithRed:0.74f green:0.44f blue:1.00f alpha:0.92f].CGColor width:1.5f];
        _hitMarkerLayer = [self makeShapeLayer:[UIColor whiteColor].CGColor width:2.4f];
        _hitMarkerLayer.lineCap = kCALineCapRound;
        _hitMarkerLayer.opacity = 0.0f;
        _espItemArrowAirdropLayer = [self makeShapeLayer:[UIColor colorWithRed:1.00f green:0.44f blue:0.26f alpha:0.95f].CGColor width:1.5f];
        _espItemArrowAirdropLayer.fillColor = [UIColor colorWithRed:1.00f green:0.44f blue:0.26f alpha:0.80f].CGColor;
        _espItemArrowTombLayer = [self makeShapeLayer:[UIColor colorWithRed:1.00f green:0.84f blue:0.31f alpha:0.95f].CGColor width:1.5f];
        _espItemArrowTombLayer.fillColor = [UIColor colorWithRed:1.00f green:0.84f blue:0.31f alpha:0.80f].CGColor;
        _espItemArrowVehLayer = [self makeShapeLayer:[UIColor colorWithRed:0.31f green:0.76f blue:0.97f alpha:0.95f].CGColor width:1.5f];
        _espItemArrowVehLayer.fillColor = [UIColor colorWithRed:0.31f green:0.76f blue:0.97f alpha:0.80f].CGColor;

        _textPool = [NSMutableArray array];
        for (int i = 0; i < 128; ++i) {
            UILabel *lbl = [[UILabel alloc] initWithFrame:CGRectZero];
            lbl.font = [UIFont boldSystemFontOfSize:10.0f];
            lbl.textColor = [UIColor whiteColor];
            lbl.textAlignment = NSTextAlignmentCenter;
            lbl.shadowColor = [UIColor colorWithWhite:0.0f alpha:0.9f];
            lbl.shadowOffset = CGSizeMake(0.8f, 0.8f);
            lbl.hidden = YES;
            [_espCanvas addSubview:lbl];
            [_textPool addObject:lbl];
        }

        _enemyCountLabel = [[UILabel alloc] initWithFrame:CGRectMake(frame.size.width * 0.5f - 105.0f, 16.0f, 210.0f, 22.0f)];
        _enemyCountLabel.textAlignment = NSTextAlignmentCenter;
        _enemyCountLabel.font = [UIFont boldSystemFontOfSize:11.5f];
        _enemyCountLabel.textColor = [UIColor whiteColor];
        _enemyCountLabel.backgroundColor = [UIColor colorWithRed:15/255.f green:16/255.f blue:24/255.f alpha:0.75f];
        _enemyCountLabel.layer.cornerRadius = 6.0f;
        _enemyCountLabel.layer.borderWidth = 1.0f;
        _enemyCountLabel.layer.borderColor = ColBorder().CGColor;
        _enemyCountLabel.clipsToBounds = YES;
        [_espCanvas addSubview:_enemyCountLabel];

        _zoneInfoLabel = [[UILabel alloc] initWithFrame:CGRectMake(frame.size.width - 232.0f, 44.0f, 222.0f, 48.0f)];
        _zoneInfoLabel.numberOfLines = 2;
        _zoneInfoLabel.textAlignment = NSTextAlignmentRight;
        _zoneInfoLabel.font = [UIFont boldSystemFontOfSize:10.5f];
        _zoneInfoLabel.textColor = [UIColor whiteColor];
        _zoneInfoLabel.backgroundColor = [UIColor colorWithRed:15/255.f green:16/255.f blue:24/255.f alpha:0.75f];
        _zoneInfoLabel.layer.cornerRadius = 6.0f;
        _zoneInfoLabel.layer.borderWidth = 1.0f;
        _zoneInfoLabel.layer.borderColor = ColBorder().CGColor;
        _zoneInfoLabel.clipsToBounds = YES;
        _zoneInfoLabel.hidden = YES;
        [_espCanvas addSubview:_zoneInfoLabel];

        _guardStatusLabel = [[UILabel alloc] initWithFrame:CGRectMake(frame.size.width * 0.5f - 105.0f, 40.0f, 210.0f, 14.0f)];
        _guardStatusLabel.textAlignment = NSTextAlignmentCenter;
        _guardStatusLabel.font = [UIFont systemFontOfSize:9.0f weight:UIFontWeightSemibold];
        _guardStatusLabel.textColor = [UIColor colorWithWhite:0.80f alpha:1.0f];
        _guardStatusLabel.backgroundColor = [UIColor colorWithRed:15/255.f green:16/255.f blue:24/255.f alpha:0.55f];
        _guardStatusLabel.layer.cornerRadius = 4.0f;
        _guardStatusLabel.clipsToBounds = YES;
        _guardStatusLabel.hidden = YES;
        [_espCanvas addSubview:_guardStatusLabel];

        [self buildZoloMenu:frame];

        _bubbleBtn = [UIButton buttonWithType:UIButtonTypeCustom];
        _bubbleBtn.frame = CGRectMake(24.0f, 70.0f, 44.0f, 44.0f);
        _bubbleBtn.backgroundColor = ColBgWin();
        _bubbleBtn.layer.cornerRadius = 22.0f;
        _bubbleBtn.layer.borderWidth = 1.6f;
        _bubbleBtn.layer.borderColor = ColAccent().CGColor;
        _bubbleBtn.layer.shadowColor = [UIColor blackColor].CGColor;
        _bubbleBtn.layer.shadowOpacity = 0.45f;
        _bubbleBtn.layer.shadowRadius = 6.0f;
        _bubbleBtn.layer.shadowOffset = CGSizeMake(0, 2);
        [_bubbleBtn setTitle:@"Z" forState:UIControlStateNormal];
        [_bubbleBtn setTitleColor:ColAccent() forState:UIControlStateNormal];
        _bubbleBtn.titleLabel.font = [UIFont systemFontOfSize:17.0f weight:UIFontWeightHeavy];
        [_bubbleBtn addTarget:self action:@selector(toggleMenu) forControlEvents:UIControlEventTouchUpInside];
        UIPanGestureRecognizer *pan = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(onDragBubble:)];
        pan.cancelsTouchesInView = YES;
        [_bubbleBtn addGestureRecognizer:pan];
        [secureCanvas addSubview:_bubbleBtn];

        _blinkBtn = [UIButton buttonWithType:UIButtonTypeCustom];
        _blinkBtn.frame = CGRectMake(24.0f, 126.0f, 48.0f, 48.0f);
        _blinkBtn.layer.cornerRadius = 24.0f;
        _blinkBtn.layer.borderWidth = 1.8f;
        _blinkBtn.layer.shadowColor = [UIColor blackColor].CGColor;
        _blinkBtn.layer.shadowOpacity = 0.45f;
        _blinkBtn.layer.shadowRadius = 6.0f;
        _blinkBtn.layer.shadowOffset = CGSizeMake(0, 2);
        _blinkBtn.titleLabel.font = [UIFont systemFontOfSize:10.5f weight:UIFontWeightBold];
        _blinkBtn.titleLabel.numberOfLines = 2;
        _blinkBtn.titleLabel.textAlignment = NSTextAlignmentCenter;
        _blinkBtn.hidden = !Config::Get().blink.showBubble;
        [_blinkBtn addTarget:self action:@selector(toggleBlink) forControlEvents:UIControlEventTouchUpInside];
        UIPanGestureRecognizer *blinkPan = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(onDragBubble:)];
        blinkPan.cancelsTouchesInView = YES;
        [_blinkBtn addGestureRecognizer:blinkPan];
        UILongPressGestureRecognizer *blinkCancel = [[UILongPressGestureRecognizer alloc] initWithTarget:self action:@selector(onCancelBlink:)];
        blinkCancel.minimumPressDuration = 0.65;
        [_blinkBtn addGestureRecognizer:blinkCancel];
        [secureCanvas addSubview:_blinkBtn];
        _blinkVisualOn = YES; // force initial OFF styling pass
        [self applyBlinkBubbleStyle:NO elapsed:0.0f];

        _btBtn = [UIButton buttonWithType:UIButtonTypeCustom];
        _btBtn.frame = CGRectMake(24.0f, 184.0f, 48.0f, 48.0f);
        _btBtn.layer.cornerRadius = 24.0f;
        _btBtn.layer.borderWidth = 1.8f;
        _btBtn.layer.shadowColor = [UIColor blackColor].CGColor;
        _btBtn.layer.shadowOpacity = 0.45f;
        _btBtn.layer.shadowRadius = 6.0f;
        _btBtn.layer.shadowOffset = CGSizeMake(0, 2);
        _btBtn.titleLabel.font = [UIFont systemFontOfSize:10.0f weight:UIFontWeightBold];
        _btBtn.titleLabel.numberOfLines = 2;
        _btBtn.titleLabel.textAlignment = NSTextAlignmentCenter;
        _btBtn.hidden = !Config::Get().backtrack.showBubble;
        [_btBtn addTarget:self action:@selector(toggleBacktrackBubble) forControlEvents:UIControlEventTouchUpInside];
        UIPanGestureRecognizer *btPan = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(onDragBubble:)];
        btPan.cancelsTouchesInView = YES;
        [_btBtn addGestureRecognizer:btPan];
        [secureCanvas addSubview:_btBtn];
        _btVisualOn = YES;
        [self applyBacktrackStyle:NO holding:NO pkts:0];

        {
            const auto& tr = Config::Get().trigger;
            _fireMarkerBtn = [UIButton buttonWithType:UIButtonTypeCustom];
            _fireMarkerBtn.frame = CGRectMake(0, 0, 44.0f, 44.0f);
            _fireMarkerBtn.center = CGPointMake(frame.size.width * tr.fireBtnX, frame.size.height * tr.fireBtnY);
            _fireMarkerBtn.layer.cornerRadius = 22.0f;
            _fireMarkerBtn.layer.borderWidth = 2.0f;
            _fireMarkerBtn.layer.borderColor = ColOrange().CGColor;
            _fireMarkerBtn.backgroundColor = [ColOrange() colorWithAlphaComponent:0.22f];
            [_fireMarkerBtn setTitle:@"FIRE" forState:UIControlStateNormal];
            [_fireMarkerBtn setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
            _fireMarkerBtn.titleLabel.font = [UIFont systemFontOfSize:9.5f weight:UIFontWeightHeavy];
            _fireMarkerBtn.hidden = !tr.showFireMarker;
            UIPanGestureRecognizer *firePan = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(onDragFireMarker:)];
            firePan.cancelsTouchesInView = YES;
            [_fireMarkerBtn addGestureRecognizer:firePan];
            [secureCanvas addSubview:_fireMarkerBtn];
        }

        _displayLink = [CADisplayLink displayLinkWithTarget:self selector:@selector(onFrame)];
        _displayLink.preferredFramesPerSecond = 60;
        [_displayLink addToRunLoop:[NSRunLoop mainRunLoop] forMode:NSRunLoopCommonModes];
    }
    return self;
}

- (void)onDragBubble:(UIPanGestureRecognizer *)pan {
    CGPoint tr = [pan translationInView:self];
    UIView *v = pan.view;
    CGFloat nx = fmax(26.0f, fmin(self.bounds.size.width - 26.0f, v.center.x + tr.x));
    CGFloat ny = fmax(26.0f, fmin(self.bounds.size.height - 26.0f, v.center.y + tr.y));
    v.center = CGPointMake(nx, ny);
    [pan setTranslation:CGPointZero inView:self];
}

- (void)onDragFireMarker:(UIPanGestureRecognizer *)pan {
    CGFloat w = fmax(1.0f, self.bounds.size.width);
    CGFloat h = fmax(1.0f, self.bounds.size.height);
    if (pan.state == UIGestureRecognizerStateBegan) _draggingFireMarker = YES;
    CGPoint tr = [pan translationInView:self];
    UIView *v = pan.view;
    CGFloat nx = fmax(22.0f, fmin(w - 22.0f, v.center.x + tr.x));
    CGFloat ny = fmax(22.0f, fmin(h - 22.0f, v.center.y + tr.y));
    v.center = CGPointMake(nx, ny);
    [pan setTranslation:CGPointZero inView:self];
    Config::Get().trigger.fireBtnX = static_cast<float>(nx / w);
    Config::Get().trigger.fireBtnY = static_cast<float>(ny / h);
    if (pan.state == UIGestureRecognizerStateEnded || pan.state == UIGestureRecognizerStateCancelled) {
        _draggingFireMarker = NO;
        Config::SavePersisted();
    }
}

- (void)toggleMenu {
    _panelVisible = !_panelVisible;
    _menuPanel.hidden = !_panelVisible;
    if (!_panelVisible) Config::SavePersisted();
}

- (void)onSaveTap:(UIButton *)sender {
    Config::SavePersisted();
    [sender setTitle:@"SAVED" forState:UIControlStateNormal];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        [sender setTitle:@"SAVE" forState:UIControlStateNormal];
    });
}

- (void)applyBlinkBubbleStyle:(BOOL)active elapsed:(float)elapsed {
    if (active) {
        if (!_blinkVisualOn) {
            _blinkBtn.backgroundColor = [UIColor colorWithRed:0.06f green:0.78f blue:0.46f alpha:0.94f];
            _blinkBtn.layer.borderColor = [UIColor colorWithRed:0.45f green:1.0f blue:0.72f alpha:1.0f].CGColor;
            [_blinkBtn setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
            _blinkVisualOn = YES;
        }
        bool inGap = Blink::IsInPulseGap();
        NSString *txt = inGap ? @"SYNC" : [NSString stringWithFormat:@"ON\n%.1fs", elapsed];
        if (![[_blinkBtn titleForState:UIControlStateNormal] isEqualToString:txt]) {
            [_blinkBtn setTitle:txt forState:UIControlStateNormal];
        }
    } else if (_blinkVisualOn) {
        _blinkBtn.backgroundColor = [UIColor colorWithRed:18/255.f green:20/255.f blue:30/255.f alpha:0.92f];
        _blinkBtn.layer.borderColor = [UIColor colorWithRed:1.0f green:0.32f blue:0.32f alpha:0.88f].CGColor;
        [_blinkBtn setTitleColor:[UIColor colorWithRed:1.0f green:0.65f blue:0.65f alpha:1.0f] forState:UIControlStateNormal];
        [_blinkBtn setTitle:@"BLINK" forState:UIControlStateNormal];
        _blinkVisualOn = NO;
    }

    if (_blinkMenuStatusLbl) {
        NSString *st = nil;
        if (active) {
            st = Blink::IsInPulseGap()
                ? [NSString stringWithFormat:@"PULSE SYNC  •  %d pkts draining", Blink::GetQueuedPacketCount()]
                : [NSString stringWithFormat:@"HOLDING  •  %.1fs  •  %d pkts queued", elapsed, Blink::GetQueuedPacketCount()];
        } else if (Blink::IsDraining()) {
            st = [NSString stringWithFormat:@"DRAINING FIFO  •  %d pkts left", Blink::GetQueuedPacketCount()];
        } else {
            st = @"IDLE  •  Passing packets normally";
        }
        if (![_blinkMenuStatusLbl.text isEqualToString:st]) {
            _blinkMenuStatusLbl.text = st;
            _blinkMenuStatusLbl.textColor = active ? [UIColor colorWithRed:0.35f green:0.98f blue:0.65f alpha:1.0f] : ColTextSub();
        }
    }
    if (_blinkMenuToggleBtn) {
        NSString *bt = active ? @"Flush & Stop" : @"Start Blink";
        if (![[_blinkMenuToggleBtn titleForState:UIControlStateNormal] isEqualToString:bt]) {
            [_blinkMenuToggleBtn setTitle:bt forState:UIControlStateNormal];
            _blinkMenuToggleBtn.backgroundColor = active
                ? [UIColor colorWithRed:0.08f green:0.70f blue:0.44f alpha:0.95f]
                : ColAccent();
        }
    }
}

- (void)toggleBlink {
    uintptr_t world = UE4::GetGWorld();
    uintptr_t localPawn = world ? UE4::GetLocalPawn(world) : 0;
    FVector curPos{};
    float curHp = -1.0f;
    if (localPawn) {
        float p3[3] = {0, 0, 0};
        if (UE4Names::GetActorWorldPos(localPawn, p3)) {
            curPos = { p3[0], p3[1], p3[2] };
        }
        curHp = Mem::Read<float>(localPawn + Offsets::Char_Health);
    }
    bool nextActive = !Blink::IsActive();
    Blink::SetActive(nextActive, curPos, curHp);
    [self applyBlinkBubbleStyle:Blink::IsActive() elapsed:Blink::GetElapsedSeconds()];
}

- (void)onCancelBlink:(UILongPressGestureRecognizer *)lp {
    if (lp.state == UIGestureRecognizerStateBegan && Blink::IsActive()) {
        Blink::Cancel();
        [self applyBlinkBubbleStyle:NO elapsed:0.0f];
    }
}

- (void)onCancelBlinkTap {
    if (Blink::IsActive()) {
        Blink::Cancel();
        [self applyBlinkBubbleStyle:NO elapsed:0.0f];
    }
}

- (void)toggleBacktrackBubble {
    auto& bt = Config::Get().backtrack;
    bt.enabled = !bt.enabled;
    if (!bt.enabled) Backtrack::FlushNow();
    [self applyBacktrackStyle:bt.enabled holding:Backtrack::IsHolding() pkts:Backtrack::GetQueuedPacketCount()];
}

- (void)onFlushBacktrackTap {
    Backtrack::FlushNow();
    [self applyBacktrackStyle:Config::Get().backtrack.enabled holding:NO pkts:0];
}

- (void)applyBacktrackStyle:(BOOL)enabled holding:(BOOL)holding pkts:(int)pkts {
    if (enabled) {
        _btBtn.backgroundColor = holding
            ? [UIColor colorWithRed:0.46f green:0.20f blue:0.86f alpha:0.95f]
            : [UIColor colorWithRed:26/255.f green:22/255.f blue:44/255.f alpha:0.94f];
        _btBtn.layer.borderColor = ColPurple().CGColor;
        [_btBtn setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
        bool isRewStyle = (Config::Get().backtrack.style == 0);
        NSString *t = holding
            ? (isRewStyle ? @"BT\nREW" : [NSString stringWithFormat:@"BT\n%dp", pkts])
            : (isRewStyle ? @"BT\n0ms" : @"BT\nRDY");
        if (![[_btBtn titleForState:UIControlStateNormal] isEqualToString:t]) {
            [_btBtn setTitle:t forState:UIControlStateNormal];
        }
        _btVisualOn = YES;
    } else if (_btVisualOn) {
        _btBtn.backgroundColor = [UIColor colorWithRed:18/255.f green:20/255.f blue:30/255.f alpha:0.92f];
        _btBtn.layer.borderColor = [UIColor colorWithWhite:1.0f alpha:0.22f].CGColor;
        [_btBtn setTitleColor:ColTextSub() forState:UIControlStateNormal];
        [_btBtn setTitle:@"BT\nOFF" forState:UIControlStateNormal];
        _btVisualOn = NO;
    }
    if (_btMenuStatusLbl) {
        bool isRewStyle = (Config::Get().backtrack.style == 0);
        NSString *st = nil;
        if (!enabled) {
            st = @"DISABLED  •  No backtrack active";
        } else if (isRewStyle) {
            st = Backtrack::IsRewinding()
                ? [NSString stringWithFormat:@"REWINDING  •  %dms window  •  0ms self-lag", Backtrack::GetActiveDelayMs()]
                : [NSString stringWithFormat:@"ARMED (CLIENT REWIND)  •  %dms  •  0ms self-lag", Backtrack::GetActiveDelayMs()];
        } else {
            st = holding
                ? [NSString stringWithFormat:@"DELAYING UDP  •  %dms  •  %d pkts held", Backtrack::GetActiveDelayMs(), pkts]
                : [NSString stringWithFormat:@"ARMED (SMART UDP)  •  %.0fms asymmetric", Config::Get().backtrack.delayMs];
        }
        if (![_btMenuStatusLbl.text isEqualToString:st]) {
            _btMenuStatusLbl.text = st;
            _btMenuStatusLbl.textColor = holding ? ColPurple() : (enabled ? ColTextMain() : ColTextSub());
        }
    }
}

- (UIView *)hitTest:(CGPoint)point withEvent:(UIEvent *)event {
    if (_panelVisible && CGRectContainsPoint(_menuPanel.frame, point)) {
        return [super hitTest:point withEvent:event];
    }
    if (CGRectContainsPoint(_bubbleBtn.frame, point)) {
        return _bubbleBtn;
    }
    if (!_blinkBtn.hidden && CGRectContainsPoint(_blinkBtn.frame, point)) {
        return _blinkBtn;
    }
    if (!_btBtn.hidden && CGRectContainsPoint(_btBtn.frame, point)) {
        return _btBtn;
    }
    if (!_fireMarkerBtn.hidden && CGRectContainsPoint(_fireMarkerBtn.frame, point)) {
        return _fireMarkerBtn;
    }
    return nil;
}

typedef void (^SwitchBlock)(BOOL on);
typedef void (^SliderBlock)(float val);
typedef void (^CycleBlock)(int idx);

- (CGFloat)addSectionHeader:(UIView *)p y:(CGFloat)y title:(NSString *)t accent:(UIColor *)accent {
    CGFloat w = p.bounds.size.width - 24.0f;
    CGFloat topPad = (y > 14.0f) ? 8.0f : 2.0f;
    CGFloat hy = y + topPad;

    UIView *dot = [[UIView alloc] initWithFrame:CGRectMake(12.0f, hy + 5.0f, 3.0f, 10.0f)];
    dot.backgroundColor = accent ?: ColAccent();
    dot.layer.cornerRadius = 1.5f;
    [p addSubview:dot];

    UILabel *lbl = [[UILabel alloc] initWithFrame:CGRectMake(20.0f, hy + 2.0f, w - 8.0f, 16.0f)];
    lbl.text = [t uppercaseString];
    lbl.font = [UIFont systemFontOfSize:9.5f weight:UIFontWeightBold];
    lbl.textColor = ColTextSub();
    [p addSubview:lbl];

    UIView *sep = [[UIView alloc] initWithFrame:CGRectMake(12.0f, hy + 20.0f, w, 0.8f)];
    sep.backgroundColor = [UIColor colorWithWhite:1.0f alpha:0.06f];
    [p addSubview:sep];

    return hy + 26.0f;
}

- (CGFloat)addSectionHeader:(UIView *)p y:(CGFloat)y title:(NSString *)t {
    return [self addSectionHeader:p y:y title:t accent:ColAccent()];
}

- (CGFloat)addToggleRow:(UIView *)p y:(CGFloat)y title:(NSString *)t sub:(NSString *)s on:(BOOL)on cb:(SwitchBlock)cb {
    CGFloat w = p.bounds.size.width - 24.0f;
    CGFloat h = s ? 42.0f : 34.0f;
    UIView *card = [[UIView alloc] initWithFrame:CGRectMake(12.0f, y, w, h)];
    card.backgroundColor = ColBgCard();
    card.layer.cornerRadius = 8.0f;
    card.layer.borderWidth = 0.8f;
    card.layer.borderColor = ColBorder().CGColor;

    UILabel *lbl = [[UILabel alloc] initWithFrame:CGRectMake(12.0f, s ? 5.0f : 8.0f, w - 68.0f, 17.0f)];
    lbl.text = t;
    lbl.font = [UIFont systemFontOfSize:11.5f weight:UIFontWeightSemibold];
    lbl.textColor = ColTextMain();
    [card addSubview:lbl];

    if (s) {
        UILabel *sub = [[UILabel alloc] initWithFrame:CGRectMake(12.0f, 22.0f, w - 68.0f, 14.0f)];
        sub.text = s;
        sub.font = [UIFont systemFontOfSize:9.0f weight:UIFontWeightRegular];
        sub.textColor = ColTextSub();
        [card addSubview:sub];
    }

    UISwitch *sw = [[UISwitch alloc] initWithFrame:CGRectZero];
    sw.on = on;
    sw.onTintColor = ColAccent();
    sw.transform = CGAffineTransformMakeScale(0.72f, 0.72f);
    sw.center = CGPointMake(w - 28.0f, h * 0.5f);
    objc_setAssociatedObject(sw, "cb", cb, OBJC_ASSOCIATION_COPY_NONATOMIC);
    [sw addTarget:self action:@selector(onSwChanged:) forControlEvents:UIControlEventValueChanged];
    [card addSubview:sw];
    [p addSubview:card];
    return y + h + 6.0f;
}

- (void)onSwChanged:(UISwitch *)sw {
    SwitchBlock cb = objc_getAssociatedObject(sw, "cb");
    if (cb) cb(sw.isOn);
}

- (CGFloat)addSliderRow:(UIView *)p y:(CGFloat)y title:(NSString *)t min:(float)mn max:(float)mx val:(float)v fmt:(NSString *)fmt cb:(SliderBlock)cb {
    CGFloat w = p.bounds.size.width - 24.0f;
    UIView *card = [[UIView alloc] initWithFrame:CGRectMake(12.0f, y, w, 46.0f)];
    card.backgroundColor = ColBgCard();
    card.layer.cornerRadius = 8.0f;
    card.layer.borderWidth = 0.8f;
    card.layer.borderColor = ColBorder().CGColor;

    UILabel *lbl = [[UILabel alloc] initWithFrame:CGRectMake(12.0f, 5.0f, w - 96.0f, 16.0f)];
    lbl.text = t;
    lbl.font = [UIFont systemFontOfSize:11.0f weight:UIFontWeightSemibold];
    lbl.textColor = ColTextMain();
    [card addSubview:lbl];

    UILabel *valLbl = [[UILabel alloc] initWithFrame:CGRectMake(w - 82.0f, 4.0f, 70.0f, 17.0f)];
    valLbl.text = [NSString stringWithFormat:fmt, v];
    valLbl.font = [UIFont monospacedDigitSystemFontOfSize:10.5f weight:UIFontWeightBold];
    valLbl.textColor = ColAccent();
    valLbl.textAlignment = NSTextAlignmentRight;
    [card addSubview:valLbl];

    UISlider *sl = [[UISlider alloc] initWithFrame:CGRectMake(12.0f, 22.0f, w - 24.0f, 20.0f)];
    sl.minimumValue = mn; sl.maximumValue = mx; sl.value = v;
    sl.minimumTrackTintColor = ColAccent();
    sl.maximumTrackTintColor = [UIColor colorWithWhite:1.0f alpha:0.14f];
    objc_setAssociatedObject(sl, "cb", cb, OBJC_ASSOCIATION_COPY_NONATOMIC);
    objc_setAssociatedObject(sl, "valLbl", valLbl, OBJC_ASSOCIATION_ASSIGN);
    objc_setAssociatedObject(sl, "fmt", fmt, OBJC_ASSOCIATION_COPY_NONATOMIC);
    [sl addTarget:self action:@selector(onSlChanged:) forControlEvents:UIControlEventValueChanged];
    [card addSubview:sl];
    [p addSubview:card];
    return y + 52.0f;
}

- (void)onSlChanged:(UISlider *)sl {
    SliderBlock cb = objc_getAssociatedObject(sl, "cb");
    UILabel *valLbl = objc_getAssociatedObject(sl, "valLbl");
    NSString *fmt = objc_getAssociatedObject(sl, "fmt");
    if (valLbl) valLbl.text = [NSString stringWithFormat:fmt, sl.value];
    if (cb) cb(sl.value);
}

- (CGFloat)addComboRow:(UIView *)p y:(CGFloat)y title:(NSString *)t opts:(NSArray<NSString *> *)opts idx:(int)idx cb:(CycleBlock)cb {
    CGFloat w = p.bounds.size.width - 24.0f;
    UIButton *btn = [UIButton buttonWithType:UIButtonTypeCustom];
    btn.frame = CGRectMake(12.0f, y, w, 36.0f);
    btn.backgroundColor = ColBgCard();
    btn.layer.cornerRadius = 8.0f;
    btn.layer.borderWidth = 0.8f;
    btn.layer.borderColor = ColBorder().CGColor;

    UILabel *titleLbl = [[UILabel alloc] initWithFrame:CGRectMake(12.0f, 0.0f, w * 0.52f, 36.0f)];
    titleLbl.text = t;
    titleLbl.font = [UIFont systemFontOfSize:11.0f weight:UIFontWeightSemibold];
    titleLbl.textColor = ColTextMain();
    titleLbl.userInteractionEnabled = NO;
    [btn addSubview:titleLbl];

    int safeIdx = (idx >= 0 && idx < (int)opts.count) ? idx : 0;
    UILabel *pill = [[UILabel alloc] initWithFrame:CGRectMake(w * 0.54f, 6.0f, w * 0.46f - 10.0f, 24.0f)];
    pill.text = [NSString stringWithFormat:@"%@  ›", opts[safeIdx]];
    pill.font = [UIFont systemFontOfSize:10.0f weight:UIFontWeightBold];
    pill.textColor = ColAccent();
    pill.textAlignment = NSTextAlignmentCenter;
    pill.backgroundColor = ColAccentDim();
    pill.layer.cornerRadius = 6.0f;
    pill.layer.borderWidth = 0.7f;
    pill.layer.borderColor = ColBorderHi().CGColor;
    pill.clipsToBounds = YES;
    pill.userInteractionEnabled = NO;
    [btn addSubview:pill];

    objc_setAssociatedObject(btn, "cb", cb, OBJC_ASSOCIATION_COPY_NONATOMIC);
    objc_setAssociatedObject(btn, "opts", opts, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    objc_setAssociatedObject(btn, "pill", pill, OBJC_ASSOCIATION_ASSIGN);
    objc_setAssociatedObject(btn, "idx", @(safeIdx), OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    [btn addTarget:self action:@selector(onComboTap:) forControlEvents:UIControlEventTouchUpInside];
    [p addSubview:btn];
    return y + 42.0f;
}

- (void)onComboTap:(UIButton *)btn {
    CycleBlock cb = objc_getAssociatedObject(btn, "cb");
    NSArray<NSString *> *opts = objc_getAssociatedObject(btn, "opts");
    UILabel *pill = objc_getAssociatedObject(btn, "pill");
    NSNumber *cur = objc_getAssociatedObject(btn, "idx");
    int nxt = (cur.intValue + 1) % (int)opts.count;
    objc_setAssociatedObject(btn, "idx", @(nxt), OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    if (pill) pill.text = [NSString stringWithFormat:@"%@  ›", opts[nxt]];
    if (cb) cb(nxt);
}

- (void)buildZoloMenu:(CGRect)bounds {
    CGFloat W = fmin(604.0f, bounds.size.width - 28.0f);
    CGFloat H = fmin(376.0f, bounds.size.height - 28.0f);
    _panelVisible = NO;
    _menuPanel = [[UIView alloc] initWithFrame:CGRectMake((bounds.size.width - W) * 0.5f, (bounds.size.height - H) * 0.5f, W, H)];
    _menuPanel.backgroundColor = ColBgWin();
    _menuPanel.layer.cornerRadius = 13.0f;
    _menuPanel.layer.borderWidth = 1.0f;
    _menuPanel.layer.borderColor = ColBorderHi().CGColor;
    _menuPanel.clipsToBounds = YES;
    _menuPanel.hidden = YES;
    [(self.secureCanvas ?: self) addSubview:_menuPanel];

    // Header (44pt) with draggable pan handle + version pill + close [X]
    UIView *hdr = [[UIView alloc] initWithFrame:CGRectMake(0, 0, W, 44.0f)];
    hdr.backgroundColor = ColBgHeader();
    UIPanGestureRecognizer *menuPan = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(onDragMenu:)];
    [hdr addGestureRecognizer:menuPan];
    [_menuPanel addSubview:hdr];

    UIView *hdrSep = [[UIView alloc] initWithFrame:CGRectMake(0, 43.2f, W, 0.8f)];
    hdrSep.backgroundColor = ColBorder();
    [hdr addSubview:hdrSep];

    UIView *brandDot = [[UIView alloc] initWithFrame:CGRectMake(14.0f, 17.0f, 8.0f, 8.0f)];
    brandDot.backgroundColor = ColAccent();
    brandDot.layer.cornerRadius = 4.0f;
    [hdr addSubview:brandDot];

    UILabel *titleLbl = [[UILabel alloc] initWithFrame:CGRectMake(28.0f, 11.0f, 120.0f, 20.0f)];
    titleLbl.text = @"ZOLO";
    titleLbl.font = [UIFont systemFontOfSize:14.5f weight:UIFontWeightHeavy];
    titleLbl.textColor = ColTextMain();
    [hdr addSubview:titleLbl];

    UILabel *verPill = [[UILabel alloc] initWithFrame:CGRectMake(80.0f, 13.0f, 64.0f, 17.0f)];
    verPill.text = @"v4.7.0";
    verPill.font = [UIFont monospacedDigitSystemFontOfSize:9.5f weight:UIFontWeightBold];
    verPill.textColor = ColAccent();
    verPill.textAlignment = NSTextAlignmentCenter;
    verPill.backgroundColor = ColAccentDim();
    verPill.layer.cornerRadius = 5.0f;
    verPill.clipsToBounds = YES;
    [hdr addSubview:verPill];

    UILabel *subLbl = [[UILabel alloc] initWithFrame:CGRectMake(154.0f, 13.0f, W - 264.0f, 17.0f)];
    subLbl.text = @"Custom Suite";
    subLbl.font = [UIFont systemFontOfSize:10.5f weight:UIFontWeightMedium];
    subLbl.textColor = ColTextSub();
    [hdr addSubview:subLbl];

    UIButton *saveBtn = [UIButton buttonWithType:UIButtonTypeCustom];
    saveBtn.frame = CGRectMake(W - 100.0f, 10.0f, 54.0f, 24.0f);
    saveBtn.backgroundColor = ColAccentDim();
    saveBtn.layer.cornerRadius = 6.0f;
    saveBtn.layer.borderWidth = 0.8f;
    saveBtn.layer.borderColor = ColAccent().CGColor;
    [saveBtn setTitle:@"SAVE" forState:UIControlStateNormal];
    [saveBtn setTitleColor:ColAccent() forState:UIControlStateNormal];
    saveBtn.titleLabel.font = [UIFont systemFontOfSize:9.5f weight:UIFontWeightBold];
    [saveBtn addTarget:self action:@selector(onSaveTap:) forControlEvents:UIControlEventTouchUpInside];
    [hdr addSubview:saveBtn];

    UIButton *closeBtn = [UIButton buttonWithType:UIButtonTypeCustom];
    closeBtn.frame = CGRectMake(W - 38.0f, 8.0f, 28.0f, 28.0f);
    closeBtn.backgroundColor = [UIColor colorWithWhite:1.0f alpha:0.06f];
    closeBtn.layer.cornerRadius = 7.0f;
    closeBtn.layer.borderWidth = 0.8f;
    closeBtn.layer.borderColor = ColBorder().CGColor;
    [closeBtn setTitle:@"×" forState:UIControlStateNormal];
    [closeBtn setTitleColor:ColTextMain() forState:UIControlStateNormal];
    closeBtn.titleLabel.font = [UIFont systemFontOfSize:16.0f weight:UIFontWeightSemibold];
    [closeBtn addTarget:self action:@selector(toggleMenu) forControlEvents:UIControlEventTouchUpInside];
    [hdr addSubview:closeBtn];

    // Left Sidebar (140pt)
    CGFloat sideW = 140.0f;
    CGFloat bodyH = H - 44.0f;
    UIView *side = [[UIView alloc] initWithFrame:CGRectMake(0, 44.0f, sideW, bodyH)];
    side.backgroundColor = ColBgSide();
    [_menuPanel addSubview:side];

    UIView *sideSep = [[UIView alloc] initWithFrame:CGRectMake(sideW - 0.8f, 0, 0.8f, bodyH)];
    sideSep.backgroundColor = ColBorder();
    [side addSubview:sideSep];

    NSArray *tabs = @[ @"Player", @"Items", @"Aimbot", @"Memory", @"Skins", @"Custom", @"Console" ];
    _tabButtons    = [NSMutableArray array];
    _tabIndicators = [NSMutableArray array];
    _tabPages      = [NSMutableArray array];
    CGFloat ty = 10.0f;
    CGFloat pageW = W - sideW;
    CGFloat pageH = bodyH;

    for (int i = 0; i < (int)tabs.count; ++i) {
        UIButton *tb = [UIButton buttonWithType:UIButtonTypeCustom];
        tb.frame = CGRectMake(10.0f, ty, sideW - 20.0f, 32.0f);
        tb.layer.cornerRadius = 8.0f;
        tb.tag = i;
        tb.contentHorizontalAlignment = UIControlContentHorizontalAlignmentLeft;
        tb.titleEdgeInsets = UIEdgeInsetsMake(0, 14.0f, 0, 8.0f);
        tb.titleLabel.font = [UIFont systemFontOfSize:11.5f weight:UIFontWeightSemibold];
        [tb setTitle:tabs[i] forState:UIControlStateNormal];
        [tb addTarget:self action:@selector(onTabTap:) forControlEvents:UIControlEventTouchUpInside];

        UIView *bar = [[UIView alloc] initWithFrame:CGRectMake(4.0f, 8.0f, 3.0f, 16.0f)];
        bar.backgroundColor = ColAccent();
        bar.layer.cornerRadius = 1.5f;
        bar.hidden = (i != 0);
        bar.userInteractionEnabled = NO;
        [tb addSubview:bar];

        [side addSubview:tb];
        [_tabButtons addObject:tb];
        [_tabIndicators addObject:bar];
        ty += 37.0f;

        if (i == 5 || i == 6) {
            UIView *container = [[UIView alloc] initWithFrame:CGRectMake(sideW, 44.0f, pageW, pageH)];
            container.backgroundColor = [UIColor clearColor];
            container.hidden = YES;
            [_menuPanel addSubview:container];
            [_tabPages addObject:container];
        } else {
            UIScrollView *pg = [[UIScrollView alloc] initWithFrame:CGRectMake(sideW, 44.0f, pageW, pageH)];
            pg.hidden = (i != 0);
            pg.showsVerticalScrollIndicator = YES;
            pg.indicatorStyle = UIScrollViewIndicatorStyleWhite;
            [_menuPanel addSubview:pg];
            [_tabPages addObject:pg];
        }
    }

    // Bottom of sidebar: Hide Recording compact card
    UIView *hrCard = [[UIView alloc] initWithFrame:CGRectMake(10.0f, bodyH - 46.0f, sideW - 20.0f, 36.0f)];
    hrCard.backgroundColor = ColBgCard();
    hrCard.layer.cornerRadius = 8.0f;
    hrCard.layer.borderWidth = 0.8f;
    hrCard.layer.borderColor = ColBorder().CGColor;
    [side addSubview:hrCard];

    UILabel *hrLbl = [[UILabel alloc] initWithFrame:CGRectMake(9.0f, 4.0f, sideW - 72.0f, 28.0f)];
    hrLbl.text = @"Hide\nStream";
    hrLbl.numberOfLines = 2;
    hrLbl.font = [UIFont systemFontOfSize:9.5f weight:UIFontWeightSemibold];
    hrLbl.textColor = ColTextSub();
    [hrCard addSubview:hrLbl];

    UISwitch *hrSw = [[UISwitch alloc] initWithFrame:CGRectZero];
    hrSw.on = Config::Get().hideRecording;
    hrSw.onTintColor = ColAccent();
    hrSw.transform = CGAffineTransformMakeScale(0.60f, 0.60f);
    hrSw.center = CGPointMake(hrCard.bounds.size.width - 23.0f, 18.0f);
    __weak UISceneOverlayHostView *weakSelf = self;
    SwitchBlock hrCb = ^(BOOL on) {
        Config::Get().hideRecording = on;
        weakSelf.hideRecContainer.secureTextEntry = on;
        [weakSelf syncSecureCanvasHierarchy];
    };
    objc_setAssociatedObject(hrSw, "cb", hrCb, OBJC_ASSOCIATION_COPY_NONATOMIC);
    [hrSw addTarget:self action:@selector(onSwChanged:) forControlEvents:UIControlEventValueChanged];
    [hrCard addSubview:hrSw];

    [self populatePlayerTab:(UIScrollView *)_tabPages[0]];
    [self populateItemTab:(UIScrollView *)_tabPages[1]];
    [self populateAimbotTab:(UIScrollView *)_tabPages[2]];
    [self populateMemoryTab:(UIScrollView *)_tabPages[3]];
    [self populateSkinTab:(UIScrollView *)_tabPages[4]];
    [self populateCustomTab:_tabPages[5]];
    [self populateConsoleTab:_tabPages[6]];
    [self selectTab:0];
}

- (void)onDragMenu:(UIPanGestureRecognizer *)pan {
    CGPoint tr = [pan translationInView:self];
    CGFloat hw = _menuPanel.bounds.size.width * 0.5f;
    CGFloat hh = _menuPanel.bounds.size.height * 0.5f;
    CGFloat nx = fmax(hw, fmin(self.bounds.size.width - hw, _menuPanel.center.x + tr.x));
    CGFloat ny = fmax(hh, fmin(self.bounds.size.height - hh, _menuPanel.center.y + tr.y));
    _menuPanel.center = CGPointMake(nx, ny);
    [pan setTranslation:CGPointZero inView:self];
}

- (void)onTabTap:(UIButton *)sender {
    [self selectTab:(int)sender.tag];
}

- (void)selectTab:(int)idx {
    Config::Get().activeTab = idx;
    for (int i = 0; i < (int)_tabPages.count; ++i) {
        BOOL sel = (i == idx);
        _tabPages[i].hidden = !sel;
        _tabButtons[i].backgroundColor = sel ? ColAccentDim() : [UIColor clearColor];
        _tabButtons[i].layer.borderWidth = sel ? 0.8f : 0.0f;
        _tabButtons[i].layer.borderColor = sel ? ColBorderHi().CGColor : [UIColor clearColor].CGColor;
        [_tabButtons[i] setTitleColor:(sel ? ColTextMain() : ColTextSub()) forState:UIControlStateNormal];
        _tabIndicators[i].hidden = !sel;
    }
    if (idx == 6) {
        [self refreshConsoleIfNeeded:YES];
    }
}

- (void)onCustomSubTap:(UIButton *)sender {
    [self selectCustomSubTab:(int)sender.tag];
}

- (void)selectCustomSubTab:(int)idx {
    _activeCustomSubTab = idx;
    for (int i = 0; i < (int)_customSubPages.count; ++i) {
        BOOL sel = (i == idx);
        _customSubPages[i].hidden = !sel;
        UIColor *accent = (i == 1) ? ColOrange() : ((i == 2) ? ColCyan() : ((i == 3) ? ColPurple() : ColAccent()));
        _customSubButtons[i].backgroundColor = sel ? [accent colorWithAlphaComponent:0.18f] : [UIColor clearColor];
        _customSubButtons[i].layer.borderWidth = sel ? 0.9f : 0.0f;
        _customSubButtons[i].layer.borderColor = sel ? [accent colorWithAlphaComponent:0.55f].CGColor : [UIColor clearColor].CGColor;
        [_customSubButtons[i] setTitleColor:(sel ? ColTextMain() : ColTextSub()) forState:UIControlStateNormal];
    }
}

- (void)populatePlayerTab:(UIScrollView *)p {
    auto& pl = Config::Get().player;
    auto& hm = Config::Get().hitmarker;
    CGFloat y = 10.0f;
    y = [self addSectionHeader:p y:y title:@"Master & Rendering"];
    y = [self addToggleRow:p y:y title:@"ESP Players" sub:@"Master switch for player visuals" on:pl.enabled cb:^(BOOL v){ Config::Get().player.enabled = v; }];
    y = [self addToggleRow:p y:y title:@"Player Box" sub:@"Corner frame around players" on:pl.box cb:^(BOOL v){ Config::Get().player.box = v; }];
    y = [self addToggleRow:p y:y title:@"Player Bone" sub:@"Visibility-colored skeleton" on:pl.bone cb:^(BOOL v){ Config::Get().player.bone = v; }];
    y = [self addToggleRow:p y:y title:@"Player Line" sub:@"Top snapline to targets" on:pl.line cb:^(BOOL v){ Config::Get().player.line = v; }];
    y = [self addSliderRow:p y:y title:@"ESP Distance" min:150 max:300 val:pl.espDistance fmt:@"%.0fm" cb:^(float v){ Config::Get().player.espDistance = v; }];

    y = [self addSectionHeader:p y:y title:@"Player Info & Filters"];
    y = [self addToggleRow:p y:y title:@"Player Health" sub:@"Overhead health bar" on:pl.health cb:^(BOOL v){ Config::Get().player.health = v; }];
    y = [self addToggleRow:p y:y title:@"Player Name" sub:@"Display name tag" on:pl.name cb:^(BOOL v){ Config::Get().player.name = v; }];
    y = [self addToggleRow:p y:y title:@"Player Distance" sub:@"Range readout in meters" on:pl.distance cb:^(BOOL v){ Config::Get().player.distance = v; }];
    y = [self addToggleRow:p y:y title:@"Player Weapon" sub:@"Equipped weapon label" on:pl.weapon cb:^(BOOL v){ Config::Get().player.weapon = v; }];
    y = [self addToggleRow:p y:y title:@"Enemy Loadout" sub:@"Armor / helmet / bag level badges" on:pl.armorLv cb:^(BOOL v){ Config::Get().player.armorLv = v; }];
    y = [self addToggleRow:p y:y title:@"Enemy Ammo" sub:@"Magazine readout (clip / max)" on:pl.ammo cb:^(BOOL v){ Config::Get().player.ammo = v; }];
    y = [self addToggleRow:p y:y title:@"Enemy Reloading" sub:@"Reload state indicator" on:pl.reload cb:^(BOOL v){ Config::Get().player.reload = v; }];
    y = [self addToggleRow:p y:y title:@"Enemy ADS" sub:@"Aiming-down-sights indicator" on:pl.ads cb:^(BOOL v){ Config::Get().player.ads = v; }];
    y = [self addToggleRow:p y:y title:@"Skip Bots" sub:@"Hide AI opponents" on:pl.skipBot cb:^(BOOL v){ Config::Get().player.skipBot = v; }];
    y = [self addToggleRow:p y:y title:@"Show Teammates" sub:@"Include squadmates on overlay" on:pl.showTeammates cb:^(BOOL v){ Config::Get().player.showTeammates = v; }];

    y = [self addSectionHeader:p y:y title:@"HUD & Tactical Alerts"];
    y = [self addToggleRow:p y:y title:@"Enemy Count" sub:@"Top-center player & bot counter" on:pl.enemyCount cb:^(BOOL v){ Config::Get().player.enemyCount = v; }];
    y = [self addToggleRow:p y:y title:@"Arrow 360" sub:@"Offscreen directional indicators" on:pl.arrow360 cb:^(BOOL v){ Config::Get().player.arrow360 = v; }];
    y = [self addSliderRow:p y:y title:@"Arrow Radius" min:80 max:320 val:pl.arrowRadius fmt:@"%.0fpx" cb:^(float v){ Config::Get().player.arrowRadius = v; }];
    y = [self addToggleRow:p y:y title:@"Grenade Warning" sub:@"Live projectile & blast warning" on:pl.grenadeWarning cb:^(BOOL v){ Config::Get().player.grenadeWarning = v; }];
    y = [self addToggleRow:p y:y title:@"Grenade Timer & Ring" sub:@"Fuse countdown, blast radius ring, trajectory & landing marker" on:pl.grenadeTimer cb:^(BOOL v){ Config::Get().player.grenadeTimer = v; }];

    y = [self addSectionHeader:p y:y title:@"Hit Feedback"];
    y = [self addToggleRow:p y:y title:@"Hit Markers" sub:@"Master switch for hit feedback" on:hm.enabled cb:^(BOOL v){ Config::Get().hitmarker.enabled = v; }];
    y = [self addToggleRow:p y:y title:@"Damage Numbers" sub:@"Floating damage readout on target" on:hm.damageNumbers cb:^(BOOL v){ Config::Get().hitmarker.damageNumbers = v; }];
    y = [self addToggleRow:p y:y title:@"Hit Marker X" sub:@"Crosshair X flash on hit" on:hm.hitMarker cb:^(BOOL v){ Config::Get().hitmarker.hitMarker = v; }];
    y = [self addToggleRow:p y:y title:@"Kill Confirm" sub:@"Kill banner + match counter" on:hm.killConfirm cb:^(BOOL v){ Config::Get().hitmarker.killConfirm = v; }];
    y = [self addToggleRow:p y:y title:@"Kill Feed" sub:@"You killed <name> line" on:hm.killFeed cb:^(BOOL v){ Config::Get().hitmarker.killFeed = v; }];
    y = [self addToggleRow:p y:y title:@"Knock Banner" sub:@"KNOCKED DOWN when target is only downed" on:hm.knockIndicator cb:^(BOOL v){ Config::Get().hitmarker.knockIndicator = v; }];
    y = [self addSliderRow:p y:y title:@"Damage Fade" min:400 max:2500 val:hm.durationMs fmt:@"%.0fms" cb:^(float v){ Config::Get().hitmarker.durationMs = v; }];
    y = [self addSliderRow:p y:y title:@"Marker Size" min:0.6f max:2.0f val:hm.markerSize fmt:@"%.2fx" cb:^(float v){ Config::Get().hitmarker.markerSize = v; }];
    p.contentSize = CGSizeMake(p.bounds.size.width, y + 14.0f);
}

- (void)populateItemTab:(UIScrollView *)p {
    auto& it = Config::Get().item;
    auto& zn = Config::Get().zone;
    CGFloat y = 10.0f;
    y = [self addSectionHeader:p y:y title:@"Loot & Crates"];
    y = [self addToggleRow:p y:y title:@"Draw Items" sub:@"Show ground loot labels" on:it.drawItem cb:^(BOOL v){ Config::Get().item.drawItem = v; }];
    y = [self addToggleRow:p y:y title:@"TombBox / LootBox" sub:@"Player death crates" on:it.drawTombBox cb:^(BOOL v){ Config::Get().item.drawTombBox = v; }];
    y = [self addToggleRow:p y:y title:@"Airdrop Crates" sub:@"Supply drops" on:it.drawAirdrop cb:^(BOOL v){ Config::Get().item.drawAirdrop = v; }];
    y = [self addToggleRow:p y:y title:@"Offscreen Arrows" sub:@"Edge arrows for airdrop / tomb crate / vehicle" on:it.itemArrows cb:^(BOOL v){ Config::Get().item.itemArrows = v; }];
    y = [self addToggleRow:p y:y title:@"Zone Info HUD" sub:@"Safe-zone timer + edge distance" on:zn.enabled cb:^(BOOL v){ Config::Get().zone.enabled = v; }];
    y = [self addToggleRow:p y:y title:@"Airdrop State Labels" sub:@"Falling / landed / smoke / super drop" on:zn.airdropState cb:^(BOOL v){ Config::Get().zone.airdropState = v; }];
    y = [self addSliderRow:p y:y title:@"Item Distance" min:50 max:200 val:it.itemDistance fmt:@"%.0fm" cb:^(float v){ Config::Get().item.itemDistance = v; }];

    y = [self addSectionHeader:p y:y title:@"Weapons"];
    y = [self addToggleRow:p y:y title:@"Assault Rifles" sub:@"AR" on:it.ar cb:^(BOOL v){ Config::Get().item.ar = v; }];
    y = [self addToggleRow:p y:y title:@"SR / DMR" sub:@"Sniper & DMR" on:it.srDmr cb:^(BOOL v){ Config::Get().item.srDmr = v; }];
    y = [self addToggleRow:p y:y title:@"SMG" sub:@"Submachine gun" on:it.smg cb:^(BOOL v){ Config::Get().item.smg = v; }];
    y = [self addToggleRow:p y:y title:@"Shotgun" sub:nil on:it.shotgun cb:^(BOOL v){ Config::Get().item.shotgun = v; }];
    y = [self addToggleRow:p y:y title:@"LMG" sub:@"M249 / DP-28 / MG3" on:it.lmg cb:^(BOOL v){ Config::Get().item.lmg = v; }];
    y = [self addToggleRow:p y:y title:@"Pistol" sub:nil on:it.pistol cb:^(BOOL v){ Config::Get().item.pistol = v; }];
    y = [self addToggleRow:p y:y title:@"Melee" sub:nil on:it.melee cb:^(BOOL v){ Config::Get().item.melee = v; }];

    y = [self addSectionHeader:p y:y title:@"Ammunition"];
    y = [self addToggleRow:p y:y title:@"Ammo 9mm" sub:nil on:it.ammo9mm cb:^(BOOL v){ Config::Get().item.ammo9mm = v; }];
    y = [self addToggleRow:p y:y title:@"Ammo 7.62" sub:nil on:it.ammo762 cb:^(BOOL v){ Config::Get().item.ammo762 = v; }];
    y = [self addToggleRow:p y:y title:@"Ammo 5.56" sub:nil on:it.ammo556 cb:^(BOOL v){ Config::Get().item.ammo556 = v; }];
    y = [self addToggleRow:p y:y title:@"Ammo 12 Gauge" sub:nil on:it.ammo12g cb:^(BOOL v){ Config::Get().item.ammo12g = v; }];
    y = [self addToggleRow:p y:y title:@"Ammo .45 ACP" sub:nil on:it.ammo45 cb:^(BOOL v){ Config::Get().item.ammo45 = v; }];
    y = [self addToggleRow:p y:y title:@"Ammo 300 Magnum" sub:nil on:it.ammo300 cb:^(BOOL v){ Config::Get().item.ammo300 = v; }];
    y = [self addToggleRow:p y:y title:@"Crossbow Bolt" sub:nil on:it.ammoBolt cb:^(BOOL v){ Config::Get().item.ammoBolt = v; }];

    y = [self addSectionHeader:p y:y title:@"Optics & Scopes"];
    y = [self addToggleRow:p y:y title:@"Red Dot" sub:nil on:it.scopeRedDot cb:^(BOOL v){ Config::Get().item.scopeRedDot = v; }];
    y = [self addToggleRow:p y:y title:@"Holographic" sub:nil on:it.scopeHolo cb:^(BOOL v){ Config::Get().item.scopeHolo = v; }];
    y = [self addToggleRow:p y:y title:@"Scope 2x" sub:nil on:it.scope2x cb:^(BOOL v){ Config::Get().item.scope2x = v; }];
    y = [self addToggleRow:p y:y title:@"Scope 3x" sub:nil on:it.scope3x cb:^(BOOL v){ Config::Get().item.scope3x = v; }];
    y = [self addToggleRow:p y:y title:@"Scope 4x" sub:nil on:it.scope4x cb:^(BOOL v){ Config::Get().item.scope4x = v; }];
    y = [self addToggleRow:p y:y title:@"Scope 6x" sub:nil on:it.scope6x cb:^(BOOL v){ Config::Get().item.scope6x = v; }];
    y = [self addToggleRow:p y:y title:@"Scope 8x" sub:nil on:it.scope8x cb:^(BOOL v){ Config::Get().item.scope8x = v; }];

    y = [self addSectionHeader:p y:y title:@"Armor, Meds & Throwables"];
    y = [self addToggleRow:p y:y title:@"Heal & Boost" sub:nil on:it.heal cb:^(BOOL v){ Config::Get().item.heal = v; }];
    y = [self addToggleRow:p y:y title:@"Backpack Lv3" sub:nil on:it.bagLv3 cb:^(BOOL v){ Config::Get().item.bagLv3 = v; }];
    y = [self addToggleRow:p y:y title:@"Helmet Lv3" sub:nil on:it.helmetLv3 cb:^(BOOL v){ Config::Get().item.helmetLv3 = v; }];
    y = [self addToggleRow:p y:y title:@"Vest Lv3" sub:nil on:it.vestLv3 cb:^(BOOL v){ Config::Get().item.vestLv3 = v; }];
    y = [self addToggleRow:p y:y title:@"Frag Grenade" sub:nil on:it.grenade cb:^(BOOL v){ Config::Get().item.grenade = v; }];
    y = [self addToggleRow:p y:y title:@"Smoke Grenade" sub:nil on:it.smoke cb:^(BOOL v){ Config::Get().item.smoke = v; }];
    y = [self addToggleRow:p y:y title:@"Stun Grenade" sub:nil on:it.stun cb:^(BOOL v){ Config::Get().item.stun = v; }];
    y = [self addToggleRow:p y:y title:@"Molotov" sub:nil on:it.molotov cb:^(BOOL v){ Config::Get().item.molotov = v; }];

    auto& ah = Config::Get().autoHeal;
    y = [self addSectionHeader:p y:y title:@"Auto Heal"];
    y = [self addToggleRow:p y:y title:@"Enable Auto Heal" sub:@"Use meds automatically when HP drops below threshold" on:ah.enabled cb:^(BOOL v){ Config::Get().autoHeal.enabled = v; }];
    y = [self addSliderRow:p y:y title:@"HP Threshold" min:10 max:100 val:ah.hpThreshold fmt:@"%.0f%%" cb:^(float v){ Config::Get().autoHeal.hpThreshold = v; }];
    y = [self addToggleRow:p y:y title:@"Med Kit" sub:@"601006" on:ah.useMedkit cb:^(BOOL v){ Config::Get().autoHeal.useMedkit = v; }];
    y = [self addToggleRow:p y:y title:@"First Aid" sub:@"601005" on:ah.useFirstAid cb:^(BOOL v){ Config::Get().autoHeal.useFirstAid = v; }];
    y = [self addToggleRow:p y:y title:@"Bandage" sub:@"601004" on:ah.useBandage cb:^(BOOL v){ Config::Get().autoHeal.useBandage = v; }];
    y = [self addToggleRow:p y:y title:@"Energy Drink" sub:@"601001" on:ah.useDrink cb:^(BOOL v){ Config::Get().autoHeal.useDrink = v; }];
    y = [self addToggleRow:p y:y title:@"Painkiller" sub:@"601003" on:ah.usePills cb:^(BOOL v){ Config::Get().autoHeal.usePills = v; }];
    y = [self addSliderRow:p y:y title:@"Min Delay" min:0 max:1000 val:(float)ah.minDelayMs fmt:@"%.0fms" cb:^(float v){ Config::Get().autoHeal.minDelayMs = (int)v; }];
    y = [self addSliderRow:p y:y title:@"Max Delay" min:0 max:2000 val:(float)ah.maxDelayMs fmt:@"%.0fms" cb:^(float v){ Config::Get().autoHeal.maxDelayMs = (int)v; }];
    y = [self addSliderRow:p y:y title:@"Cooldown" min:1000 max:10000 val:(float)ah.cooldownMs fmt:@"%.0fms" cb:^(float v){ Config::Get().autoHeal.cooldownMs = (int)v; }];

    y = [self addSectionHeader:p y:y title:@"Vehicles"];
    y = [self addToggleRow:p y:y title:@"Draw Vehicles" sub:@"Show vehicle markers" on:it.drawVehicles cb:^(BOOL v){ Config::Get().item.drawVehicles = v; }];
    y = [self addSliderRow:p y:y title:@"Vehicle Distance" min:50 max:300 val:it.vehicleDistance fmt:@"%.0fm" cb:^(float v){ Config::Get().item.vehicleDistance = v; }];
    y = [self addToggleRow:p y:y title:@"Vehicle Telemetry" sub:@"Name, health, speed & occupants" on:it.vehTelemetry cb:^(BOOL v){ Config::Get().item.vehTelemetry = v; }];
    y = [self addToggleRow:p y:y title:@"Veh Health Bar" sub:@"Engine health state bar" on:it.vehHealthBar cb:^(BOOL v){ Config::Get().item.vehHealthBar = v; }];
    y = [self addToggleRow:p y:y title:@"Veh Speed" sub:@"Speed readout (km/h)" on:it.vehSpeed cb:^(BOOL v){ Config::Get().item.vehSpeed = v; }];
    y = [self addToggleRow:p y:y title:@"Veh Occupants" sub:@"Occupied seat count" on:it.vehOccupants cb:^(BOOL v){ Config::Get().item.vehOccupants = v; }];
    static const char* kVehNames[27] = {
        "Motorbike","Dacia","UAZ","Buggy","Pickup","Mini Bus","Mirado","PG117","Aquarail",
        "Rony","Scooter","Snow Mobile","Tuk Tuk","Snow Bike","Surf Board","Snow Board",
        "Amphibious","Lada Niva","UAV","Mega Drop","Lamborghini","Gold Mirado","Big Foot",
        "UH60","CoupeRB","UTV","Helicopter"
    };
    for (int i = 0; i < 27; ++i) {
        y = [self addToggleRow:p y:y title:[NSString stringWithUTF8String:kVehNames[i]] sub:nil on:it.veh[i] cb:^(BOOL v){ Config::Get().item.veh[i] = v; }];
    }
    p.contentSize = CGSizeMake(p.bounds.size.width, y + 14.0f);
}

- (void)populateAimbotTab:(UIScrollView *)p {
    auto& a = Config::Get().aim;
    CGFloat y = 10.0f;
    y = [self addSectionHeader:p y:y title:@"Engine Aimbot"];
    y = [self addToggleRow:p y:y title:@"Enable Aimbot" sub:@"Controller angle assist" on:a.enabled cb:^(BOOL v){ Config::Get().aim.enabled = v; }];
    y = [self addToggleRow:p y:y title:@"Draw Aim FOV" sub:@"Render FOV radius circle" on:a.drawFov cb:^(BOOL v){ Config::Get().aim.drawFov = v; }];
    y = [self addToggleRow:p y:y title:@"Draw Target Line" sub:@"Snapline to locked target" on:a.drawTargetLine cb:^(BOOL v){ Config::Get().aim.drawTargetLine = v; }];

    y = [self addSectionHeader:p y:y title:@"Targeting & Filters"];
    y = [self addComboRow:p y:y title:@"Target Bone" opts:@[@"Head", @"Neck", @"Chest", @"Pelvis", @"Auto"] idx:a.targetBone cb:^(int i){ Config::Get().aim.targetBone = i; }];
    y = [self addComboRow:p y:y title:@"Trigger Mode" opts:@[@"Fire", @"ADS", @"Fire or ADS", @"Always"] idx:a.triggerMode cb:^(int i){ Config::Get().aim.triggerMode = i; }];
    y = [self addToggleRow:p y:y title:@"Check Visible" sub:@"Do not lock behind cover" on:a.checkVisible cb:^(BOOL v){ Config::Get().aim.checkVisible = v; }];
    y = [self addToggleRow:p y:y title:@"Skip Bots" sub:@"Ignore AI players" on:a.skipBot cb:^(BOOL v){ Config::Get().aim.skipBot = v; }];
    y = [self addToggleRow:p y:y title:@"Skip Knocked" sub:@"Ignore downed enemies" on:a.skipKnock cb:^(BOOL v){ Config::Get().aim.skipKnock = v; }];
    y = [self addToggleRow:p y:y title:@"Shotgun Aim" sub:@"Instant shotgun lock tuning" on:a.shotgunAim cb:^(BOOL v){ Config::Get().aim.shotgunAim = v; }];

    y = [self addSectionHeader:p y:y title:@"Range, Speed & Recoil"];
    y = [self addSliderRow:p y:y title:@"Aim Distance" min:20 max:300 val:a.aimDistance fmt:@"%.0fm" cb:^(float v){ Config::Get().aim.aimDistance = v; }];
    y = [self addSliderRow:p y:y title:@"FOV" min:10 max:180 val:a.fov fmt:@"%.0f" cb:^(float v){ Config::Get().aim.fov = v; }];
    y = [self addSliderRow:p y:y title:@"Aim Speed" min:1 max:12 val:a.aimSpeed fmt:@"%.1f" cb:^(float v){ Config::Get().aim.aimSpeed = v; }];
    y = [self addToggleRow:p y:y title:@"Distance Recoil Comp" sub:@"Scale vertical compensation by range" on:a.distRecoilComp cb:^(BOOL v){ Config::Get().aim.distRecoilComp = v; }];
    y = [self addSliderRow:p y:y title:@"Recoil Value" min:1 max:3 val:a.recoilValue fmt:@"%.2f" cb:^(float v){ Config::Get().aim.recoilValue = v; }];
    y = [self addToggleRow:p y:y title:@"Macro Pull Down" sub:@"Steady pull down while firing" on:a.macroRecoil cb:^(BOOL v){ Config::Get().aim.macroRecoil = v; }];
    y = [self addSliderRow:p y:y title:@"Macro Value" min:1 max:5 val:a.macroValue fmt:@"%.2f" cb:^(float v){ Config::Get().aim.macroValue = v; }];
    p.contentSize = CGSizeMake(p.bounds.size.width, y + 14.0f);
}

- (void)populateMemoryTab:(UIScrollView *)p {
    auto& m = Config::Get().mem;
    CGFloat y = 10.0f;
    y = [self addSectionHeader:p y:y title:@"Camera & Movement"];
    y = [self addToggleRow:p y:y title:@"iPad View" sub:@"Custom wide camera perspective" on:m.ipadView cb:^(BOOL v){ Config::Get().mem.ipadView = v; }];
    y = [self addSliderRow:p y:y title:@"Camera Value" min:80 max:140 val:m.cameraValue fmt:@"%.0f" cb:^(float v){ Config::Get().mem.cameraValue = v; }];
    y = [self addToggleRow:p y:y title:@"Fast Parachute" sub:@"Faster drop & landing speed" on:m.fastChute cb:^(BOOL v){ Config::Get().mem.fastChute = v; }];

    y = [self addSectionHeader:p y:y title:@"Weapon Enhancements"];
    y = [self addToggleRow:p y:y title:@"Hit X" sub:@"High velocity projectile" on:m.hitX cb:^(BOOL v){ Config::Get().mem.hitX = v; }];
    y = [self addToggleRow:p y:y title:@"Small Crosshair" sub:@"Tighter hipfire weapon spread" on:m.smallCrosshair cb:^(BOOL v){ Config::Get().mem.smallCrosshair = v; }];
    y = [self addToggleRow:p y:y title:@"No Recoil" sub:@"Scale recoil & spread multiplier factors (partial by strength)" on:m.noRecoil cb:^(BOOL v){ Config::Get().mem.noRecoil = v; }];
    y = [self addSliderRow:p y:y title:@"No Recoil Strength" min:0.0f max:1.0f val:m.noRecoilStrength fmt:@"%.2f" cb:^(float v){ Config::Get().mem.noRecoilStrength = v; }];
    y = [self addToggleRow:p y:y title:@"No Weapon Shake" sub:@"Eliminate recoil & camera shake" on:m.noWeaponShake cb:^(BOOL v){ Config::Get().mem.noWeaponShake = v; }];

    y = [self addSectionHeader:p y:y title:@"Account & Storage" accent:[UIColor colorWithRed:0.95f green:0.32f blue:0.34f alpha:1.0f]];
    UIButton *rst = [UIButton buttonWithType:UIButtonTypeSystem];
    rst.frame = CGRectMake(12.0f, y + 2.0f, p.bounds.size.width - 24.0f, 38.0f);
    rst.backgroundColor = [UIColor colorWithRed:0.78f green:0.18f blue:0.22f alpha:0.92f];
    rst.layer.cornerRadius = 8.0f;
    rst.layer.borderWidth = 0.8f;
    rst.layer.borderColor = [UIColor colorWithRed:1.0f green:0.45f blue:0.45f alpha:0.45f].CGColor;
    [rst setTitle:@"Clean All App Data (Reset Guest)" forState:UIControlStateNormal];
    [rst setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    rst.titleLabel.font = [UIFont systemFontOfSize:11.5f weight:UIFontWeightBold];
    [rst addTarget:self action:@selector(onCleanAppData:) forControlEvents:UIControlEventTouchUpInside];
    [p addSubview:rst];
    y += 50.0f;
    p.contentSize = CGSizeMake(p.bounds.size.width, y + 14.0f);
}

- (void)onCleanAppData:(UIButton *)sender {
    Features::ResetGuestAccount();
    [sender setTitle:@"Cleaned! Restarting..." forState:UIControlStateNormal];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.5 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        Features::ResetGuestAccount();
        _exit(0);
    });
}

- (void)refreshArmorBtnTitle:(UIButton *)btn {
    [btn setTitle:[NSString stringWithFormat:@"Armor / Vest Skin ID: %u (0 = off)", Config::Get().skin.armorSkinId] forState:UIControlStateNormal];
}

- (void)onArmorSkinTap:(UIButton *)btn {
    UIAlertController *ac = [UIAlertController alertControllerWithTitle:@"Armor / Vest Skin ID"
                                                                message:@"Enter a 1503xxxxxx vest skin item ID (0 = off):"
                                                         preferredStyle:UIAlertControllerStyleAlert];
    [ac addTextFieldWithConfigurationHandler:^(UITextField *tf) {
        tf.keyboardType = UIKeyboardTypeNumberPad;
        tf.text = [NSString stringWithFormat:@"%u", Config::Get().skin.armorSkinId];
    }];
    __weak UIButton *weakBtn = btn;
    [ac addAction:[UIAlertAction actionWithTitle:@"Apply" style:UIAlertActionStyleDefault handler:^(UIAlertAction *_) {
        Config::Get().skin.armorSkinId = static_cast<uint32_t>([ac.textFields.firstObject.text longLongValue]);
        [weakBtn setTitle:[NSString stringWithFormat:@"Armor / Vest Skin ID: %u (0 = off)", Config::Get().skin.armorSkinId] forState:UIControlStateNormal];
    }]];
    [ac addAction:[UIAlertAction actionWithTitle:@"Reset (0)" style:UIAlertActionStyleDestructive handler:^(UIAlertAction *_) {
        Config::Get().skin.armorSkinId = 0;
        [weakBtn setTitle:@"Armor / Vest Skin ID: 0 (0 = off)" forState:UIControlStateNormal];
    }]];
    [ac addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:nil]];
    UIViewController *vc = FindActiveKeyWindow().rootViewController;
    while (vc.presentedViewController) vc = vc.presentedViewController;
    [vc presentViewController:ac animated:YES completion:nil];
}

- (void)populateSkinTab:(UIScrollView *)p {
    auto& s = Config::Get().skin;
    CGFloat y = 10.0f;
    y = [self addSectionHeader:p y:y title:@"Skin Override Toggles"];
    y = [self addToggleRow:p y:y title:@"Enable Mod Skin" sub:@"Master skin override" on:s.enableModSkin cb:^(BOOL v){ Config::Get().skin.enableModSkin = v; }];
    y = [self addToggleRow:p y:y title:@"Mod Outfit" sub:@"Apply selected X-Suit" on:s.modOutfit cb:^(BOOL v){ Config::Get().skin.modOutfit = v; }];
    y = [self addToggleRow:p y:y title:@"Mod Weapon" sub:@"Apply selected weapon skins" on:s.modWeapon cb:^(BOOL v){ Config::Get().skin.modWeapon = v; }];
    y = [self addToggleRow:p y:y title:@"Mod Vehicle" sub:@"Vehicle skin & switch effect" on:s.modVehicle cb:^(BOOL v){ Config::Get().skin.modVehicle = v; }];
    y = [self addToggleRow:p y:y title:@"Gun In Backpack" sub:@"Weapon avatar in backpack" on:s.gunInBag cb:^(BOOL v){ Config::Get().skin.gunInBag = v; }];
    y = [self addToggleRow:p y:y title:@"Mod Backpack" sub:@"Apply backpack skin" on:s.modBackpack cb:^(BOOL v){ Config::Get().skin.modBackpack = v; }];
    y = [self addToggleRow:p y:y title:@"Mod Helmet" sub:@"Apply helmet skin" on:s.modHelmet cb:^(BOOL v){ Config::Get().skin.modHelmet = v; }];
    y = [self addToggleRow:p y:y title:@"Mod Armor" sub:@"Apply vest/armor skin" on:s.modArmor cb:^(BOOL v){ Config::Get().skin.modArmor = v; }];
    y = [self addToggleRow:p y:y title:@"Mod Parachute" sub:@"Apply parachute skin" on:s.modParachute cb:^(BOOL v){ Config::Get().skin.modParachute = v; }];
    y = [self addToggleRow:p y:y title:@"Mod Glider" sub:@"Apply glider / hoverboard skin" on:s.modGlider cb:^(BOOL v){ Config::Get().skin.modGlider = v; }];
    y = [self addToggleRow:p y:y title:@"Skin In Lobby" sub:@"Outfit and vehicle in lobby" on:s.lobbySkin cb:^(BOOL v){ Config::Get().skin.lobbySkin = v; }];
    y = [self addToggleRow:p y:y title:@"Kill Feed Skin" sub:@"Weapon skin in kill feed" on:s.killFeed cb:^(BOOL v){ Config::Get().skin.killFeed = v; }];
    y = [self addToggleRow:p y:y title:@"Death Box Skin" sub:@"Weapon skin to death box" on:s.deathBox cb:^(BOOL v){ Config::Get().skin.deathBox = v; }];

    y = [self addSectionHeader:p y:y title:@"Presets & Selectors"];
    UIButton *rnd = [UIButton buttonWithType:UIButtonTypeSystem];
    rnd.frame = CGRectMake(12.0f, y + 2.0f, p.bounds.size.width - 24.0f, 36.0f);
    rnd.backgroundColor = ColAccent();
    rnd.layer.cornerRadius = 8.0f;
    [rnd setTitle:@"Randomize Valid Skin IDs" forState:UIControlStateNormal];
    [rnd setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    rnd.titleLabel.font = [UIFont systemFontOfSize:11.5f weight:UIFontWeightBold];
    [rnd addTarget:self action:@selector(onRandomSkins) forControlEvents:UIControlEventTouchUpInside];
    [p addSubview:rnd];
    y += 46.0f;

    UIButton *armorBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    armorBtn.frame = CGRectMake(12.0f, y, p.bounds.size.width - 24.0f, 34.0f);
    armorBtn.backgroundColor = ColBgCard();
    armorBtn.layer.cornerRadius = 8.0f;
    armorBtn.layer.borderWidth = 0.8f;
    armorBtn.layer.borderColor = ColBorder().CGColor;
    [armorBtn setTitleColor:ColTextMain() forState:UIControlStateNormal];
    armorBtn.titleLabel.font = [UIFont systemFontOfSize:10.5f weight:UIFontWeightSemibold];
    [self refreshArmorBtnTitle:armorBtn];
    [armorBtn addTarget:self action:@selector(onArmorSkinTap:) forControlEvents:UIControlEventTouchUpInside];
    [p addSubview:armorBtn];
    y += 40.0f;

    _skinPickBtns = [NSMutableArray array];
    CGFloat w = p.bounds.size.width - 24.0f;
    for (int i = 0; i < 62; ++i) {
        UIView *row = [[UIView alloc] initWithFrame:CGRectMake(12.0f, y, w, 34.0f)];
        row.backgroundColor = ColBgCard();
        row.layer.cornerRadius = 8.0f;
        row.layer.borderWidth = 0.8f;
        row.layer.borderColor = ColBorder().CGColor;

        UIButton *minusBtn = [UIButton buttonWithType:UIButtonTypeSystem];
        minusBtn.frame = CGRectMake(4.0f, 4.0f, 28.0f, 26.0f);
        minusBtn.backgroundColor = [UIColor colorWithWhite:1.0f alpha:0.06f];
        minusBtn.layer.cornerRadius = 6.0f;
        [minusBtn setTitle:@"-" forState:UIControlStateNormal];
        [minusBtn setTitleColor:ColTextMain() forState:UIControlStateNormal];
        minusBtn.titleLabel.font = [UIFont systemFontOfSize:13.0f weight:UIFontWeightBold];
        minusBtn.tag = i;
        [minusBtn addTarget:self action:@selector(onSkinPrevTap:) forControlEvents:UIControlEventTouchUpInside];
        [row addSubview:minusBtn];

        UIButton *plusBtn = [UIButton buttonWithType:UIButtonTypeSystem];
        plusBtn.frame = CGRectMake(w - 32.0f, 4.0f, 28.0f, 26.0f);
        plusBtn.backgroundColor = [UIColor colorWithWhite:1.0f alpha:0.06f];
        plusBtn.layer.cornerRadius = 6.0f;
        [plusBtn setTitle:@"+" forState:UIControlStateNormal];
        [plusBtn setTitleColor:ColTextMain() forState:UIControlStateNormal];
        plusBtn.titleLabel.font = [UIFont systemFontOfSize:13.0f weight:UIFontWeightBold];
        plusBtn.tag = i;
        [plusBtn addTarget:self action:@selector(onSkinNextTap:) forControlEvents:UIControlEventTouchUpInside];
        [row addSubview:plusBtn];

        UIButton *btn = [UIButton buttonWithType:UIButtonTypeSystem];
        btn.frame = CGRectMake(36.0f, 0.0f, w - 72.0f, 34.0f);
        btn.contentHorizontalAlignment = UIControlContentHorizontalAlignmentCenter;
        btn.titleLabel.font = [UIFont systemFontOfSize:10.5f weight:UIFontWeightSemibold];
        btn.titleLabel.lineBreakMode = NSLineBreakByTruncatingTail;
        [btn setTitleColor:ColTextMain() forState:UIControlStateNormal];
        btn.tag = i;
        [self refreshSkinBtnTitle:btn];
        [btn addTarget:self action:@selector(onSkinPickModal:) forControlEvents:UIControlEventTouchUpInside];
        [row addSubview:btn];

        [p addSubview:row];
        [_skinPickBtns addObject:btn];
        y += 40.0f;
    }
    p.contentSize = CGSizeMake(p.bounds.size.width, y + 14.0f);
}

- (void)refreshSkinBtnTitle:(UIButton *)btn {
    int i = (int)btn.tag;
    const auto& cat = kSkinCategories[i];
    int sel = Config::Get().skin.selected[i];
    if (sel <= 0 || sel >= cat.count) {
        [btn setTitle:[NSString stringWithFormat:@"%s: Default (0/%d)", cat.name, cat.count - 1] forState:UIControlStateNormal];
    } else {
        [btn setTitle:[NSString stringWithFormat:@"%s: #%d/%d (ID %u)", cat.name, sel, cat.count - 1, cat.ids[sel]] forState:UIControlStateNormal];
    }
}

- (void)onRandomSkins {
    Features::RandomizeSkins();
    for (UIButton *b in _skinPickBtns) [self refreshSkinBtnTitle:b];
}

- (void)onSkinPrevTap:(UIButton *)sender {
    int i = (int)sender.tag;
    int cnt = kSkinCategories[i].count;
    int& sel = Config::Get().skin.selected[i];
    sel = (sel - 1 + cnt) % cnt;
    [self refreshSkinBtnTitle:_skinPickBtns[i]];
}

- (void)onSkinNextTap:(UIButton *)sender {
    int i = (int)sender.tag;
    int cnt = kSkinCategories[i].count;
    int& sel = Config::Get().skin.selected[i];
    sel = (sel + 1) % cnt;
    [self refreshSkinBtnTitle:_skinPickBtns[i]];
}

- (void)onSkinPickModal:(UIButton *)btn {
    int i = (int)btn.tag;
    const auto& cat = kSkinCategories[i];
    UIAlertController *ac = [UIAlertController alertControllerWithTitle:[NSString stringWithFormat:@"%s (%d options)", cat.name, cat.count]
                                                                message:@"Enter skin index (0 = Default) or pick below:"
                                                         preferredStyle:UIAlertControllerStyleAlert];
    [ac addTextFieldWithConfigurationHandler:^(UITextField *tf) {
        tf.keyboardType = UIKeyboardTypeNumberPad;
        tf.text = [NSString stringWithFormat:@"%d", Config::Get().skin.selected[i]];
        tf.placeholder = [NSString stringWithFormat:@"0 - %d", cat.count - 1];
    }];
    __weak UISceneOverlayHostView *weakSelf = self;
    [ac addAction:[UIAlertAction actionWithTitle:@"Apply Index" style:UIAlertActionStyleDefault handler:^(UIAlertAction *_) {
        int val = [ac.textFields.firstObject.text intValue];
        if (val < 0) val = 0;
        if (val >= cat.count) val = cat.count - 1;
        Config::Get().skin.selected[i] = val;
        [weakSelf refreshSkinBtnTitle:btn];
    }]];
    [ac addAction:[UIAlertAction actionWithTitle:@"Reset Default (0)" style:UIAlertActionStyleDestructive handler:^(UIAlertAction *_) {
        Config::Get().skin.selected[i] = 0;
        [weakSelf refreshSkinBtnTitle:btn];
    }]];
    [ac addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:nil]];
    UIViewController *vc = FindActiveKeyWindow().rootViewController;
    while (vc.presentedViewController) vc = vc.presentedViewController;
    [vc presentViewController:ac animated:YES completion:nil];
}

- (void)populateCustomTab:(UIView *)container {
    CGFloat W = container.bounds.size.width;
    CGFloat H = container.bounds.size.height;

    // Pinned Sub-Tab Bar inside CUSTOM: Aimbot | Trigger | Blink | Backtrack
    CGFloat barH = 44.0f;
    UIView *subBar = [[UIView alloc] initWithFrame:CGRectMake(12.0f, 8.0f, W - 24.0f, 34.0f)];
    subBar.backgroundColor = ColBgSide();
    subBar.layer.cornerRadius = 9.0f;
    subBar.layer.borderWidth = 0.8f;
    subBar.layer.borderColor = ColBorder().CGColor;
    [container addSubview:subBar];

    NSArray<NSString *> *subTitles = @[ @"Aimbot", @"Trigger", @"Blink", @"Backtrack" ];
    _customSubButtons = [NSMutableArray array];
    _customSubPages   = [NSMutableArray array];

    CGFloat segW = (subBar.bounds.size.width - 18.0f) / 4.0f;
    for (int i = 0; i < 4; ++i) {
        UIButton *sb = [UIButton buttonWithType:UIButtonTypeCustom];
        sb.frame = CGRectMake(3.0f + i * (segW + 4.0f), 3.0f, segW, 28.0f);
        sb.layer.cornerRadius = 7.0f;
        sb.tag = i;
        sb.titleLabel.font = [UIFont systemFontOfSize:10.5f weight:UIFontWeightBold];
        [sb setTitle:subTitles[i] forState:UIControlStateNormal];
        [sb addTarget:self action:@selector(onCustomSubTap:) forControlEvents:UIControlEventTouchUpInside];
        [subBar addSubview:sb];
        [_customSubButtons addObject:sb];

        UIScrollView *sp = [[UIScrollView alloc] initWithFrame:CGRectMake(0, barH + 4.0f, W, H - (barH + 4.0f))];
        sp.hidden = (i != 0);
        sp.showsVerticalScrollIndicator = YES;
        sp.indicatorStyle = UIScrollViewIndicatorStyleWhite;
        [container addSubview:sp];
        [_customSubPages addObject:sp];
    }

    // ---- Sub-Page 0: Custom Touch Aimbot ----
    UIScrollView *pAim = _customSubPages[0];
    auto& c = Config::Get().custom;
    CGFloat y = 6.0f;
    y = [self addSectionHeader:pAim y:y title:@"Synthetic Touch Aimbot"];
    y = [self addToggleRow:pAim y:y title:@"Enable Touch Aimbot" sub:@"Pure FIOSView synthetic touch (zero ProcessEvent)" on:c.enabled cb:^(BOOL v){ Config::Get().custom.enabled = v; }];
    y = [self addToggleRow:pAim y:y title:@"Draw Aim FOV" sub:@"Render pixel FOV ring on HUD" on:c.drawFov cb:^(BOOL v){ Config::Get().custom.drawFov = v; }];
    y = [self addToggleRow:pAim y:y title:@"Draw Target Line" sub:@"Snapline to active locked target" on:c.drawTargetLine cb:^(BOOL v){ Config::Get().custom.drawTargetLine = v; }];

    y = [self addSectionHeader:pAim y:y title:@"Target Selection & Rules"];
    y = [self addComboRow:pAim y:y title:@"Target Priority" opts:@[@"Crosshair (FOV)", @"Closest Distance", @"Lowest Health", @"Smart (Hybrid)"] idx:c.targetPriority cb:^(int i){ Config::Get().custom.targetPriority = i; }];
    y = [self addComboRow:pAim y:y title:@"Target Bone" opts:@[@"Head", @"Neck", @"Chest", @"Pelvis", @"Auto"] idx:c.targetBone cb:^(int i){ Config::Get().custom.targetBone = i; }];
    y = [self addComboRow:pAim y:y title:@"Trigger Mode" opts:@[@"Fire Only", @"ADS Only", @"Fire or ADS", @"Camera Touch", @"Always"] idx:c.triggerMode cb:^(int i){ Config::Get().custom.triggerMode = i; }];
    y = [self addComboRow:pAim y:y title:@"Touch Zone" opts:@[@"Right Half (Camera)", @"Full Screen"] idx:c.touchZone cb:^(int i){ Config::Get().custom.touchZone = i; }];
    y = [self addToggleRow:pAim y:y title:@"Check Visible" sub:@"Require clear line of sight" on:c.checkVisible cb:^(BOOL v){ Config::Get().custom.checkVisible = v; }];
    y = [self addToggleRow:pAim y:y title:@"Ignore Bots" sub:@"Skip AI opponents" on:c.ignoreBots cb:^(BOOL v){ Config::Get().custom.ignoreBots = v; }];
    y = [self addToggleRow:pAim y:y title:@"Ignore Knocked" sub:@"Skip downed players" on:c.ignoreKnock cb:^(BOOL v){ Config::Get().custom.ignoreKnock = v; }];

    y = [self addSectionHeader:pAim y:y title:@"FOV, Speed & Motion Dynamics"];
    y = [self addSliderRow:pAim y:y title:@"FOV Radius" min:20 max:250 val:c.fovRadius fmt:@"%.0fpx" cb:^(float v){ Config::Get().custom.fovRadius = v; }];
    y = [self addSliderRow:pAim y:y title:@"Max Distance" min:20 max:300 val:c.maxDistance fmt:@"%.0fm" cb:^(float v){ Config::Get().custom.maxDistance = v; }];
    y = [self addSliderRow:pAim y:y title:@"Smoothness" min:1.5f max:15.0f val:c.smooth fmt:@"%.1f" cb:^(float v){ Config::Get().custom.smooth = v; }];
    y = [self addSliderRow:pAim y:y title:@"X Speed" min:0.2f max:3.0f val:c.xSpeed fmt:@"%.2f" cb:^(float v){ Config::Get().custom.xSpeed = v; }];
    y = [self addSliderRow:pAim y:y title:@"Y Speed" min:0.2f max:3.0f val:c.ySpeed fmt:@"%.2f" cb:^(float v){ Config::Get().custom.ySpeed = v; }];
    y = [self addSliderRow:pAim y:y title:@"Max Step / Frame" min:2 max:35 val:c.maxStepPx fmt:@"%.1fpx" cb:^(float v){ Config::Get().custom.maxStepPx = v; }];
    y = [self addSliderRow:pAim y:y title:@"Deadzone" min:0 max:10 val:c.deadzone fmt:@"%.1fpx" cb:^(float v){ Config::Get().custom.deadzone = v; }];

    y = [self addSectionHeader:pAim y:y title:@"Ballistics & Humanization"];
    y = [self addSliderRow:pAim y:y title:@"Recoil Pull-Down" min:0 max:8 val:c.recoilPull fmt:@"%.1fpx" cb:^(float v){ Config::Get().custom.recoilPull = v; }];
    y = [self addSliderRow:pAim y:y title:@"Prediction Scale" min:0 max:1.5f val:c.predScale fmt:@"%.2f" cb:^(float v){ Config::Get().custom.predScale = v; }];
    y = [self addToggleRow:pAim y:y title:@"Long-Range Auto-Adjust" sub:@"Auto chest/neck bias, bullet drop & lead >45m" on:c.longRangeAssist cb:^(BOOL v){ Config::Get().custom.longRangeAssist = v; }];
    y = [self addToggleRow:pAim y:y title:@"Humanize Motion" sub:@"Organic curve, ramp & micro bone scatter" on:c.humanize cb:^(BOOL v){ Config::Get().custom.humanize = v; }];
    y = [self addToggleRow:pAim y:y title:@"Auto-Calibrate Scope" sub:@"Adapt sensitivity gain per zoom level" on:c.autoCalib cb:^(BOOL v){ Config::Get().custom.autoCalib = v; }];
    y = [self addSliderRow:pAim y:y title:@"Target Switch Delay" min:0 max:400 val:c.switchDelayMs fmt:@"%.0fms" cb:^(float v){ Config::Get().custom.switchDelayMs = v; }];
    pAim.contentSize = CGSizeMake(W, y + 14.0f);

    // ---- Sub-Page 1: Triggerbot & Fast Tap Extension ----
    UIScrollView *pTrig = _customSubPages[1];
    auto& tr = Config::Get().trigger;
    __weak UISceneOverlayHostView *weakSelf = self;
    CGFloat trY = 6.0f;
    trY = [self addSectionHeader:pTrig y:trY title:@"Triggerbot Master & Fire Pos" accent:ColOrange()];
    trY = [self addToggleRow:pTrig y:trY title:@"Enable Triggerbot" sub:@"Synthetic FIOSView fire tapper (Shotgun + Fast Tap)" on:tr.enabled cb:^(BOOL v){
        Config::Get().trigger.enabled = v;
        if (!v) EndTriggerTap();
    }];
    trY = [self addToggleRow:pTrig y:trY title:@"Show HUD FIRE Marker" sub:@"Drag the orange FIRE ring over your Left/Right Fire button" on:tr.showFireMarker cb:^(BOOL v){
        Config::Get().trigger.showFireMarker = v;
        weakSelf.fireMarkerBtn.hidden = !v;
    }];
    trY = [self addToggleRow:pTrig y:trY title:@"Draw Crosshair Status Ring" sub:@"Tiny ring around reticle when Shotgun/DMR is armed" on:tr.drawIndicator cb:^(BOOL v){ Config::Get().trigger.drawIndicator = v; }];

    trY = [self addSectionHeader:pTrig y:trY title:@"Shotgun Triggerbot" accent:ColOrange()];
    trY = [self addToggleRow:pTrig y:trY title:@"Shotgun Auto-Fire" sub:@"Auto-shoot S686, S1897, S12K, DBS, M1014, NS2000, Sawed-off" on:tr.shotgun cb:^(BOOL v){ Config::Get().trigger.shotgun = v; }];
    trY = [self addSliderRow:pTrig y:trY title:@"Shotgun Cooldown" min:80 max:500 val:tr.shotgunDelayMs fmt:@"%.0fms" cb:^(float v){ Config::Get().trigger.shotgunDelayMs = v; }];

    trY = [self addSectionHeader:pTrig y:trY title:@"Fast Tap Extension (Mini14 / SLR / SKS)" accent:ColOrange()];
    trY = [self addToggleRow:pTrig y:trY title:@"Enable Fast Tap Extension" sub:@"Auto rapid-tap DMRs & manual-tap weapons as Triggerbot extension" on:tr.fastTap cb:^(BOOL v){ Config::Get().trigger.fastTap = v; }];
    trY = [self addSliderRow:pTrig y:trY title:@"Tap Speed" min:4.0f max:20.0f val:tr.tapCps fmt:@"%.1f /s" cb:^(float v){ Config::Get().trigger.tapCps = v; }];
    trY = [self addComboRow:pTrig y:trY title:@"Fast Tap Activation" opts:@[@"Trigger (On Target)", @"While ADS", @"Both (Target or ADS)"] idx:tr.fastTapMode cb:^(int i){ Config::Get().trigger.fastTapMode = i; }];
    trY = [self addToggleRow:pTrig y:trY title:@"Include M16A4 & Mk47" sub:@"Rapid-tap burst/single 5.56 and 7.62 rifles" on:tr.includeBurstAR cb:^(BOOL v){ Config::Get().trigger.includeBurstAR = v; }];
    trY = [self addToggleRow:pTrig y:trY title:@"Include Semi-Auto Pistols" sub:@"Rapid-tap P92, P1911, R1895, R45, Deagle" on:tr.includePistols cb:^(BOOL v){ Config::Get().trigger.includePistols = v; }];

    trY = [self addSectionHeader:pTrig y:trY title:@"Crosshair Hitbox Rules" accent:ColOrange()];
    trY = [self addComboRow:pTrig y:trY title:@"Trigger Condition" opts:@[@"Always (Crosshair)", @"While ADS Only", @"While Touching Screen"] idx:tr.condition cb:^(int i){ Config::Get().trigger.condition = i; }];
    trY = [self addSliderRow:pTrig y:trY title:@"Trigger Tolerance" min:4 max:40 val:tr.tolerancePx fmt:@"%.0fpx" cb:^(float v){ Config::Get().trigger.tolerancePx = v; }];
    trY = [self addSliderRow:pTrig y:trY title:@"Max Trigger Distance" min:10 max:250 val:tr.maxDistance fmt:@"%.0fm" cb:^(float v){ Config::Get().trigger.maxDistance = v; }];
    trY = [self addToggleRow:pTrig y:trY title:@"Check Visible" sub:@"Require visible bones (never shoot through cover)" on:tr.checkVisible cb:^(BOOL v){ Config::Get().trigger.checkVisible = v; }];
    trY = [self addToggleRow:pTrig y:trY title:@"Ignore Bots" sub:@"Skip AI opponents" on:tr.ignoreBots cb:^(BOOL v){ Config::Get().trigger.ignoreBots = v; }];
    trY = [self addToggleRow:pTrig y:trY title:@"Ignore Knocked" sub:@"Skip downed players" on:tr.ignoreKnock cb:^(BOOL v){ Config::Get().trigger.ignoreKnock = v; }];
    pTrig.contentSize = CGSizeMake(W, trY + 14.0f);

    // ---- Sub-Page 2: Blink (UDP Packet Queue / Desync) ----
    UIScrollView *pBlink = _customSubPages[2];
    auto& bl = Config::Get().blink;
    CGFloat by = 6.0f;

    by = [self addSectionHeader:pBlink y:by title:@"Blink Packet Queue" accent:ColCyan()];

    // Live Status + Quick Control Card
    CGFloat cardW = W - 24.0f;
    UIView *stCard = [[UIView alloc] initWithFrame:CGRectMake(12.0f, by, cardW, 82.0f)];
    stCard.backgroundColor = ColBgCard();
    stCard.layer.cornerRadius = 9.0f;
    stCard.layer.borderWidth = 0.9f;
    stCard.layer.borderColor = [ColCyan() colorWithAlphaComponent:0.32f].CGColor;
    [pBlink addSubview:stCard];

    UILabel *stHdr = [[UILabel alloc] initWithFrame:CGRectMake(12.0f, 8.0f, cardW - 24.0f, 15.0f)];
    stHdr.text = @"Blink Desync Controller";
    stHdr.font = [UIFont systemFontOfSize:11.5f weight:UIFontWeightBold];
    stHdr.textColor = ColTextMain();
    [stCard addSubview:stHdr];

    _blinkMenuStatusLbl = [[UILabel alloc] initWithFrame:CGRectMake(12.0f, 25.0f, cardW - 24.0f, 14.0f)];
    _blinkMenuStatusLbl.text = @"IDLE  •  Passing packets normally";
    _blinkMenuStatusLbl.font = [UIFont monospacedDigitSystemFontOfSize:9.5f weight:UIFontWeightSemibold];
    _blinkMenuStatusLbl.textColor = ColTextSub();
    [stCard addSubview:_blinkMenuStatusLbl];

    CGFloat btnW = (cardW - 32.0f) * 0.5f;
    _blinkMenuToggleBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    _blinkMenuToggleBtn.frame = CGRectMake(12.0f, 46.0f, btnW, 28.0f);
    _blinkMenuToggleBtn.backgroundColor = ColAccent();
    _blinkMenuToggleBtn.layer.cornerRadius = 7.0f;
    [_blinkMenuToggleBtn setTitle:@"Start Blink" forState:UIControlStateNormal];
    [_blinkMenuToggleBtn setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    _blinkMenuToggleBtn.titleLabel.font = [UIFont systemFontOfSize:10.5f weight:UIFontWeightBold];
    [_blinkMenuToggleBtn addTarget:self action:@selector(toggleBlink) forControlEvents:UIControlEventTouchUpInside];
    [stCard addSubview:_blinkMenuToggleBtn];

    UIButton *cancelBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    cancelBtn.frame = CGRectMake(20.0f + btnW, 46.0f, btnW, 28.0f);
    cancelBtn.backgroundColor = [UIColor colorWithRed:0.78f green:0.20f blue:0.24f alpha:0.24f];
    cancelBtn.layer.cornerRadius = 7.0f;
    cancelBtn.layer.borderWidth = 0.8f;
    cancelBtn.layer.borderColor = [UIColor colorWithRed:1.0f green:0.38f blue:0.38f alpha:0.45f].CGColor;
    [cancelBtn setTitle:@"Cancel / Snap Back" forState:UIControlStateNormal];
    [cancelBtn setTitleColor:[UIColor colorWithRed:1.0f green:0.65f blue:0.65f alpha:1.0f] forState:UIControlStateNormal];
    cancelBtn.titleLabel.font = [UIFont systemFontOfSize:10.5f weight:UIFontWeightBold];
    [cancelBtn addTarget:self action:@selector(onCancelBlinkTap) forControlEvents:UIControlEventTouchUpInside];
    [stCard addSubview:cancelBtn];
    by += 90.0f;

    by = [self addSectionHeader:pBlink y:by title:@"HUD & Visual Feedback" accent:ColCyan()];
    by = [self addToggleRow:pBlink y:by title:@"Floating Blink Bubble" sub:@"Draggable on-screen toggle (tap = ON/OFF, hold = cancel)" on:bl.showBubble cb:^(BOOL v){
        Config::Get().blink.showBubble = v;
        weakSelf.blinkBtn.hidden = !v;
        if (!v && Blink::IsActive()) {
            Blink::SetActive(false, FVector{});
            [weakSelf applyBlinkBubbleStyle:NO elapsed:0.0f];
        }
    }];
    by = [self addToggleRow:pBlink y:by title:@"Origin Anchor & Breadcrumb Trail" sub:@"Render frozen server position & path while blinking" on:bl.drawOriginMarker cb:^(BOOL v){ Config::Get().blink.drawOriginMarker = v; }];

    by = [self addSectionHeader:pBlink y:by title:@"Blink Mode & Strict FIFO Sync" accent:ColCyan()];
    by = [self addComboRow:pBlink y:by title:@"Blink Mode" opts:@[@"Pulse (Auto-Blink)", @"Classic (Hold & Burst)", @"Stutter (FIFO Drain)", @"Original (4dd4813)", @"Lag Sync (Constant Delay)"] idx:bl.mode cb:^(int i){ Config::Get().blink.mode = i; }];
    by = [self addToggleRow:pBlink y:by title:@"Auto-Cancel When Hit" sub:@"Instantly drop Blink queue & snap back if your HP drops" on:bl.cancelOnDamage cb:^(BOOL v){ Config::Get().blink.cancelOnDamage = v; }];
    by = [self addSliderRow:pBlink y:by title:@"Pulse Hold Window" min:150.0f max:600.0f val:bl.pulseIntervalMs fmt:@"%.0fms" cb:^(float v){ Config::Get().blink.pulseIntervalMs = v; }];
    by = [self addSliderRow:pBlink y:by title:@"Pulse Sync Gap" min:80.0f max:400.0f val:bl.pulseGapMs fmt:@"%.0fms" cb:^(float v){ Config::Get().blink.pulseGapMs = v; }];
    by = [self addSliderRow:pBlink y:by title:@"Max Hold (0 = Manual Original / 1.5s Classic)" min:0.0f max:2.0f val:bl.maxDurationSec fmt:@"%.2fs" cb:^(float v){ Config::Get().blink.maxDurationSec = (v < 0.05f) ? 0.0f : v; }];
    by = [self addSliderRow:pBlink y:by title:@"Max Blink Distance" min:2.0f max:40.0f val:bl.maxDistanceM fmt:@"%.0fm" cb:^(float v){ Config::Get().blink.maxDistanceM = v; }];
    by = [self addSliderRow:pBlink y:by title:@"Release Pace (max 1.20x)" min:1.05f max:1.20f val:bl.releasePace fmt:@"%.2fx" cb:^(float v){ Config::Get().blink.releasePace = v; }];
    by = [self addSliderRow:pBlink y:by title:@"Lag Sync Delay" min:40.0f max:240.0f val:bl.syncDelayMs fmt:@"%.0fms" cb:^(float v){ Config::Get().blink.syncDelayMs = v; }];

    // Compact usage note card
    UIView *tipCard = [[UIView alloc] initWithFrame:CGRectMake(12.0f, by + 2.0f, cardW, 54.0f)];
    tipCard.backgroundColor = [ColBgSide() colorWithAlphaComponent:0.85f];
    tipCard.layer.cornerRadius = 8.0f;
    tipCard.layer.borderWidth = 0.8f;
    tipCard.layer.borderColor = ColBorder().CGColor;
    UILabel *tipLbl = [[UILabel alloc] initWithFrame:CGRectMake(10.0f, 5.0f, cardW - 20.0f, 44.0f)];
    tipLbl.numberOfLines = 3;
    tipLbl.text = @"Original (4dd4813, default): independent mode. Ignores hit-cancel/firing, holds manually when Max Hold = 0, and flushes held packets directly on release. Classic/Pulse/Stutter use capture-time paced 1.15x FIFO drain.";
    tipLbl.font = [UIFont systemFontOfSize:9.0f weight:UIFontWeightRegular];
    tipLbl.textColor = ColTextSub();
    [tipCard addSubview:tipLbl];
    [pBlink addSubview:tipCard];
    by += 58.0f;

    pBlink.contentSize = CGSizeMake(W, by + 14.0f);

    // ---- Sub-Page 3: Backtrack (LiquidBounce-Style Incoming UDP Delay) ----
    UIScrollView *pBt = _customSubPages[3];
    auto& bt = Config::Get().backtrack;
    CGFloat ty = 6.0f;

    ty = [self addSectionHeader:pBt y:ty title:@"One-Sided Backtrack Engine" accent:ColPurple()];

    UIView *btCard = [[UIView alloc] initWithFrame:CGRectMake(12.0f, ty, cardW, 76.0f)];
    btCard.backgroundColor = ColBgCard();
    btCard.layer.cornerRadius = 9.0f;
    btCard.layer.borderWidth = 0.9f;
    btCard.layer.borderColor = [ColPurple() colorWithAlphaComponent:0.35f].CGColor;
    [pBt addSubview:btCard];

    UILabel *btHdr = [[UILabel alloc] initWithFrame:CGRectMake(12.0f, 8.0f, cardW - 120.0f, 15.0f)];
    btHdr.text = @"Dual-Mode Backtrack";
    btHdr.font = [UIFont systemFontOfSize:11.5f weight:UIFontWeightBold];
    btHdr.textColor = ColTextMain();
    [btCard addSubview:btHdr];

    _btMenuStatusLbl = [[UILabel alloc] initWithFrame:CGRectMake(12.0f, 25.0f, cardW - 120.0f, 14.0f)];
    _btMenuStatusLbl.text = @"DISABLED  •  No backtrack active";
    _btMenuStatusLbl.font = [UIFont monospacedDigitSystemFontOfSize:9.2f weight:UIFontWeightSemibold];
    _btMenuStatusLbl.textColor = ColTextSub();
    [btCard addSubview:_btMenuStatusLbl];

    UIButton *btFlushBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    btFlushBtn.frame = CGRectMake(cardW - 104.0f, 22.0f, 92.0f, 30.0f);
    btFlushBtn.backgroundColor = [ColPurple() colorWithAlphaComponent:0.22f];
    btFlushBtn.layer.cornerRadius = 7.0f;
    btFlushBtn.layer.borderWidth = 0.8f;
    btFlushBtn.layer.borderColor = [ColPurple() colorWithAlphaComponent:0.55f].CGColor;
    [btFlushBtn setTitle:@"Reset / Flush" forState:UIControlStateNormal];
    [btFlushBtn setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    btFlushBtn.titleLabel.font = [UIFont systemFontOfSize:10.0f weight:UIFontWeightBold];
    [btFlushBtn addTarget:self action:@selector(onFlushBacktrackTap) forControlEvents:UIControlEventTouchUpInside];
    [btCard addSubview:btFlushBtn];

    UILabel *btSubNote = [[UILabel alloc] initWithFrame:CGRectMake(12.0f, 44.0f, cardW - 124.0f, 26.0f)];
    btSubNote.numberOfLines = 2;
    btSubNote.text = @"Client Rewind pulls only the enemy hitbox back to their last visible spot (0ms self-lag). Smart UDP delays incoming packets asymmetrically.";
    btSubNote.font = [UIFont systemFontOfSize:8.3f weight:UIFontWeightRegular];
    btSubNote.textColor = ColTextSub();
    [btCard addSubview:btSubNote];
    ty += 84.0f;

    ty = [self addToggleRow:pBt y:ty title:@"Enable Backtrack" sub:@"Activate selected Backtrack engine" on:bt.enabled cb:^(BOOL v){
        Config::Get().backtrack.enabled = v;
        if (!v) Backtrack::FlushNow();
    }];
    ty = [self addComboRow:pBt y:ty title:@"Backtrack Method" opts:@[@"Client Rewind (0ms Lag)", @"Smart UDP Delay"] idx:bt.style cb:^(int i){
        Config::Get().backtrack.style = i;
        Backtrack::FlushNow();
    }];
    ty = [self addComboRow:pBt y:ty title:@"Trigger Mode" opts:@[@"Combat (On Fire)", @"Range / ADS", @"Always Active"] idx:bt.mode cb:^(int i){ Config::Get().backtrack.mode = i; }];
    ty = [self addToggleRow:pBt y:ty title:@"Trigger On ADS Too" sub:@"Also engage backtrack while scoped-in (Combat mode)" on:bt.triggerOnADS cb:^(BOOL v){ Config::Get().backtrack.triggerOnADS = v; }];

    ty = [self addSectionHeader:pBt y:ty title:@"Asymmetric & Aimbot Sync" accent:ColPurple()];
    ty = [self addToggleRow:pBt y:ty title:@"Aimbot Zero-Lead Sync" sub:@"Disable forward lead when target is rewound/frozen so shots connect dead-center" on:bt.syncAimbot cb:^(BOOL v){ Config::Get().backtrack.syncAimbot = v; }];
    ty = [self addToggleRow:pBt y:ty title:@"Ghost Aim (Lock Rewound Pose)" sub:@"Aimbot locks the rewound historical hitbox instead of the live body" on:bt.ghostAim cb:^(BOOL v){ Config::Get().backtrack.ghostAim = v; }];
    ty = [self addToggleRow:pBt y:ty title:@"Instant Flush On Damage" sub:@"Smart UDP: drop delay immediately if your HP drops (no late trades)" on:bt.flushOnDamage cb:^(BOOL v){ Config::Get().backtrack.flushOnDamage = v; }];
    ty = [self addToggleRow:pBt y:ty title:@"Smart Peeker Guard" sub:@"Smart UDP: only delay retreating/strafing targets, never enemies peeking you" on:bt.smartPeekGuard cb:^(BOOL v){ Config::Get().backtrack.smartPeekGuard = v; }];

    ty = [self addSectionHeader:pBt y:ty title:@"Timing & Range Window" accent:ColPurple()];
    ty = [self addSliderRow:pBt y:ty title:@"Rewind / Delay Window" min:40.0f max:240.0f val:bt.delayMs fmt:@"%.0fms" cb:^(float v){ Config::Get().backtrack.delayMs = v; }];
    ty = [self addSliderRow:pBt y:ty title:@"Engage Range" min:15.0f max:200.0f val:bt.maxRangeM fmt:@"%.0fm" cb:^(float v){ Config::Get().backtrack.maxRangeM = v; }];
    ty = [self addSliderRow:pBt y:ty title:@"Combat Sustain" min:150.0f max:1500.0f val:bt.sustainMs fmt:@"%.0fms" cb:^(float v){ Config::Get().backtrack.sustainMs = v; }];
    ty = [self addSliderRow:pBt y:ty title:@"Max Hold (UDP Mode)" min:0.1f max:1.2f val:bt.maxHoldSec fmt:@"%.1fs" cb:^(float v){ Config::Get().backtrack.maxHoldSec = v; }];

    ty = [self addSectionHeader:pBt y:ty title:@"HUD & Visuals" accent:ColPurple()];
    ty = [self addToggleRow:pBt y:ty title:@"Floating BT Bubble" sub:@"Draggable on-screen Backtrack quick toggle" on:bt.showBubble cb:^(BOOL v){
        Config::Get().backtrack.showBubble = v;
        weakSelf.btBtn.hidden = !v;
    }];
    ty = [self addToggleRow:pBt y:ty title:@"Draw Rewind Ghost Marker" sub:@"Purple diamond at hittable rewind position & vector to live body" on:bt.drawGhost cb:^(BOOL v){ Config::Get().backtrack.drawGhost = v; }];

    pBt.contentSize = CGSizeMake(W, ty + 14.0f);
    [self selectCustomSubTab:0];
}

- (void)populateConsoleTab:(UIView *)container {
    CGFloat W = container.bounds.size.width;
    CGFloat H = container.bounds.size.height;
    CGFloat pad = 10.0f;
    CGFloat innerW = W - pad * 2.0f;

    UIView *hdrCard = [[UIView alloc] initWithFrame:CGRectMake(pad, 8.0f, innerW, 56.0f)];
    hdrCard.backgroundColor = ColBgCard();
    hdrCard.layer.cornerRadius = 8.0f;
    hdrCard.layer.borderWidth = 0.8f;
    hdrCard.layer.borderColor = ColBorder().CGColor;
    [container addSubview:hdrCard];

    _consoleStatsLbl = [[UILabel alloc] initWithFrame:CGRectMake(10.0f, 5.0f, innerW - 20.0f, 15.0f)];
    _consoleStatsLbl.font = [UIFont monospacedSystemFontOfSize:10.0f weight:UIFontWeightBold];
    _consoleStatsLbl.textColor = ColCyan();
    _consoleStatsLbl.text = @"Calls: 0  |  Blocked/Spoofed: 0";
    [hdrCard addSubview:_consoleStatsLbl];

    CGFloat btnW = (innerW - 29.0f) / 4.0f;
    auto makeBtn = [&](int idx, NSString *title, SEL action, UIColor *tint) {
        UIButton *b = [UIButton buttonWithType:UIButtonTypeSystem];
        b.frame = CGRectMake(8.0f + idx * (btnW + 4.3f), 25.0f, btnW, 24.0f);
        b.backgroundColor = [tint colorWithAlphaComponent:0.15f];
        b.layer.cornerRadius = 6.0f;
        b.layer.borderWidth = 0.8f;
        b.layer.borderColor = [tint colorWithAlphaComponent:0.45f].CGColor;
        [b setTitle:title forState:UIControlStateNormal];
        [b setTitleColor:tint forState:UIControlStateNormal];
        b.titleLabel.font = [UIFont systemFontOfSize:9.5f weight:UIFontWeightBold];
        [b addTarget:self action:action forControlEvents:UIControlEventTouchUpInside];
        [hdrCard addSubview:b];
        return b;
    };

    _consoleActedOnly = NO;
    _consolePaused = NO;
    _consoleFilterBtn = makeBtn(0, @"Filter: All", @selector(onConsoleFilterTap), ColAccent());
    _consolePauseBtn  = makeBtn(1, @"Pause", @selector(onConsolePauseTap), ColCyan());
    makeBtn(2, @"Copy Log", @selector(onConsoleCopyTap), ColTextMain());
    makeBtn(3, @"Clear", @selector(onConsoleClearTap), [UIColor colorWithRed:1.0f green:0.48f blue:0.48f alpha:1.0f]);

    _consoleCountersView = [[UITextView alloc] initWithFrame:CGRectMake(pad, 70.0f, innerW, 74.0f)];
    _consoleCountersView.backgroundColor = ColBgSide();
    _consoleCountersView.layer.cornerRadius = 8.0f;
    _consoleCountersView.layer.borderWidth = 0.8f;
    _consoleCountersView.layer.borderColor = ColBorder().CGColor;
    _consoleCountersView.editable = NO;
    _consoleCountersView.selectable = YES;
    _consoleCountersView.font = [UIFont monospacedSystemFontOfSize:8.6f weight:UIFontWeightMedium];
    _consoleCountersView.textColor = ColTextSub();
    _consoleCountersView.textContainerInset = UIEdgeInsetsMake(5.0f, 7.0f, 5.0f, 7.0f);
    [container addSubview:_consoleCountersView];

    CGFloat evY = 150.0f;
    _consoleEventsView = [[UITextView alloc] initWithFrame:CGRectMake(pad, evY, innerW, H - evY - 8.0f)];
    _consoleEventsView.backgroundColor = [UIColor colorWithRed:8/255.f green:10/255.f blue:16/255.f alpha:0.98f];
    _consoleEventsView.layer.cornerRadius = 8.0f;
    _consoleEventsView.layer.borderWidth = 0.8f;
    _consoleEventsView.layer.borderColor = ColBorder().CGColor;
    _consoleEventsView.editable = NO;
    _consoleEventsView.selectable = YES;
    _consoleEventsView.font = [UIFont monospacedSystemFontOfSize:8.8f weight:UIFontWeightRegular];
    _consoleEventsView.textColor = [UIColor colorWithRed:210/255.f green:232/255.f blue:220/255.f alpha:1.0f];
    _consoleEventsView.textContainerInset = UIEdgeInsetsMake(6.0f, 7.0f, 6.0f, 7.0f);
    [container addSubview:_consoleEventsView];

    [self refreshConsoleIfNeeded:YES];
}

- (void)onConsoleFilterTap {
    _consoleActedOnly = !_consoleActedOnly;
    [_consoleFilterBtn setTitle:(_consoleActedOnly ? @"Filter: Blocks" : @"Filter: All") forState:UIControlStateNormal];
    [self refreshConsoleIfNeeded:YES];
}

- (void)onConsolePauseTap {
    _consolePaused = !_consolePaused;
    [_consolePauseBtn setTitle:(_consolePaused ? @"Resume" : @"Pause") forState:UIControlStateNormal];
    if (!_consolePaused) [self refreshConsoleIfNeeded:YES];
}

- (void)onConsoleCopyTap {
    NSMutableString *full = [NSMutableString string];
    if (_consoleStatsLbl.text) [full appendFormat:@"%@\n", _consoleStatsLbl.text];
    if (_consoleCountersView.text) [full appendFormat:@"--- Hook Counters ---\n%@\n", _consoleCountersView.text];
    if (_consoleEventsView.text) [full appendFormat:@"--- Events ---\n%@\n", _consoleEventsView.text];
    [UIPasteboard generalPasteboard].string = full;
}

- (void)onConsoleClearTap {
    HookLog::Clear();
    [self refreshConsoleIfNeeded:YES];
}

- (void)refreshConsoleIfNeeded:(BOOL)force {
    if (!_consoleStatsLbl || !_consoleCountersView || !_consoleEventsView) return;
    uint64_t tok = HookLog::CurrentChangeToken();
    if (!force && tok == _consoleLastToken) return;
    _consoleLastToken = tok;

    static constexpr size_t kNumHooks = static_cast<size_t>(HookLog::HookId::Count);
    HookLog::CounterSnapshot counters[kNumHooks]{};
    HookLog::EventSnapshot events[96]{};
    uint64_t totalCalls = 0, totalActed = 0, seq = 0;
    size_t evCnt = HookLog::ReadSnapshot(counters, kNumHooks, events, 96,
                                         _consoleActedOnly ? true : false,
                                         &totalCalls, &totalActed, &seq);

    _consoleStatsLbl.text = [NSString stringWithFormat:@"Calls: %llu   •   Blocked/Spoofed: %llu   •   Events: %zu",
                             (unsigned long long)totalCalls, (unsigned long long)totalActed, evCnt];

    NSMutableString *cntStr = [NSMutableString string];
    int col = 0;
    for (size_t i = 0; i < kNumHooks; ++i) {
        if (counters[i].calls == 0) continue;
        if (col > 0) [cntStr appendString:@"   |   "];
        if (counters[i].acted > 0) {
            [cntStr appendFormat:@"%s: %llu (%llu!)", counters[i].name,
             (unsigned long long)counters[i].calls, (unsigned long long)counters[i].acted];
        } else {
            [cntStr appendFormat:@"%s: %llu", counters[i].name, (unsigned long long)counters[i].calls];
        }
        if (++col == 3) {
            [cntStr appendString:@"\n"];
            col = 0;
        }
    }
    if (cntStr.length == 0) [cntStr appendString:@"No hook calls captured yet."];
    if (![_consoleCountersView.text isEqualToString:cntStr]) {
        _consoleCountersView.text = cntStr;
    }

    if (force || seq != _consoleLastSeq || _consoleEventsView.text.length == 0) {
        _consoleLastSeq = seq;
        NSMutableString *evStr = [NSMutableString string];
        for (size_t i = 0; i < evCnt; ++i) {
            const auto& e = events[i];
            unsigned long long sec = e.uptimeMs / 1000ULL;
            unsigned long long ds = (e.uptimeMs % 1000ULL) / 100ULL;
            const char *lvl = e.acted ? "ACT" : "PASS";
            if (e.repeats > 1) {
                [evStr appendFormat:@"[%02llu.%llus][%s] %-11s %s (x%u)\n",
                 sec, ds, lvl, e.tag, e.detail, e.repeats];
            } else {
                [evStr appendFormat:@"[%02llu.%llus][%s] %-11s %s\n",
                 sec, ds, lvl, e.tag, e.detail];
            }
        }
        if (evStr.length == 0) [evStr appendString:@"Waiting for hook activity..."];
        _consoleEventsView.text = evStr;
        if (evStr.length > 0 && !_consolePaused) {
            NSRange endRange = NSMakeRange(evStr.length - 1, 1);
            [_consoleEventsView scrollRangeToVisible:endRange];
        }
    }
}

static void AddLineSeg(CGMutablePathRef path, float x1, float y1, float x2, float y2) {
    CGPathMoveToPoint(path, nullptr, x1, y1);
    CGPathAddLineToPoint(path, nullptr, x2, y2);
}

static void DrawBoneLink(CGMutablePathRef visPath, CGMutablePathRef occPath, const UE4::PlayerSnapshot& p, int a, int b) {
    if (p.bonesScreenOk[a] && p.bonesScreenOk[b]) {
        bool segVis = p.boneVisible[a] || p.boneVisible[b];
        AddLineSeg(segVis ? visPath : occPath, p.screenBones[a].X, p.screenBones[a].Y, p.screenBones[b].X, p.screenBones[b].Y);
    }
}

- (void)syncSecureCanvasHierarchy {
    if (!_hideRecContainer) return;
    if (!CGRectEqualToRect(_hideRecContainer.frame, self.bounds)) {
        _hideRecContainer.frame = self.bounds;
    }
    if (_hideRecContainer.subviews.count == 0) {
        [_hideRecContainer setNeedsLayout];
        [_hideRecContainer layoutIfNeeded];
    }
    UIView *resolved = ResolveSecureCanvas(_hideRecContainer);
    if (!resolved) return;
    resolved.frame = _hideRecContainer.bounds;
    resolved.clipsToBounds = NO;
    resolved.hidden = NO;
    resolved.alpha = 1.0f;
    resolved.userInteractionEnabled = YES;
    if (_secureCanvas != resolved) {
        _secureCanvas = resolved;
        if (_espCanvas && _espCanvas.superview != resolved) [resolved addSubview:_espCanvas];
        if (_menuPanel && _menuPanel.superview != resolved) [resolved addSubview:_menuPanel];
        if (_bubbleBtn && _bubbleBtn.superview != resolved) [resolved addSubview:_bubbleBtn];
        if (_blinkBtn && _blinkBtn.superview != resolved) [resolved addSubview:_blinkBtn];
        if (_btBtn && _btBtn.superview != resolved) [resolved addSubview:_btBtn];
        if (_fireMarkerBtn && _fireMarkerBtn.superview != resolved) [resolved addSubview:_fireMarkerBtn];
    }
}

- (void)didMoveToWindow {
    [super didMoveToWindow];
    if (self.window) {
        [self syncSecureCanvasHierarchy];
    }
}

- (void)layoutSubviews {
    [super layoutSubviews];
    CGRect b = self.bounds;
    [self syncSecureCanvasHierarchy];
    _espCanvas.frame = b;
    _espBoxLayer.frame = b;
    _espBoxOccLayer.frame = b;
    _espLineLayer.frame = b;
    _espBoneLayer.frame = b;
    _espBoneOccLayer.frame = b;
    _espHealthLayer.frame = b;
    _espAlertLayer.frame = b;
    _aimFovLayer.frame = b;
    _blinkLayer.frame = b;
    _backtrackLayer.frame = b;
    _hitMarkerLayer.frame = b;
    _espItemArrowAirdropLayer.frame = b;
    _espItemArrowTombLayer.frame = b;
    _espItemArrowVehLayer.frame = b;
    _enemyCountLabel.frame = CGRectMake(b.size.width * 0.5f - 105.0f, 16.0f, 210.0f, 22.0f);
    _zoneInfoLabel.frame = CGRectMake(b.size.width - 232.0f, 16.0f, 222.0f, 48.0f);
    _guardStatusLabel.frame = CGRectMake(b.size.width * 0.5f - 105.0f, 40.0f, 210.0f, 14.0f);
    if (_fireMarkerBtn && !_draggingFireMarker && b.size.width > 0.0f && b.size.height > 0.0f) {
        const auto& tr = Config::Get().trigger;
        _fireMarkerBtn.center = CGPointMake(b.size.width * tr.fireBtnX, b.size.height * tr.fireBtnY);
    }
    if (_menuPanel) {
        CGFloat hw = _menuPanel.bounds.size.width * 0.5f;
        CGFloat hh = _menuPanel.bounds.size.height * 0.5f;
        CGFloat nx = fmax(hw, fmin(b.size.width - hw, _menuPanel.center.x));
        CGFloat ny = fmax(hh, fmin(b.size.height - hh, _menuPanel.center.y));
        _menuPanel.center = CGPointMake(nx, ny);
    }
}

- (void)onFrame {
    Mem::BeginFrame();
    const auto& cfg = Config::Get();
    _frameTick++;
    if (self.superview && !CGRectEqualToRect(self.frame, self.superview.bounds)) {
        self.frame = self.superview.bounds;
    }
    float W = self.bounds.size.width;
    float H = self.bounds.size.height;

    uintptr_t world = UE4::GetGWorld();
    uintptr_t pc = world ? UE4::GetLocalPlayerController(world) : 0;
    uintptr_t localPawn = world ? UE4::GetLocalPawn(world) : 0;

    if (Blink::IsActive()) {
        FVector myPos{};
        float hp = -1.0f;
        bool isDead = false;
        if (localPawn) {
            float p3[3] = {0, 0, 0};
            if (UE4Names::GetActorWorldPos(localPawn, p3)) {
                myPos = { p3[0], p3[1], p3[2] };
            }
            uint8_t deadFlag = Mem::Read<uint8_t>(localPawn + Offsets::Char_bDead);
            hp = Mem::Read<float>(localPawn + Offsets::Char_Health);
            isDead = ((deadFlag & 1u) != 0) || (hp <= 0.0f);
        }
        Blink::Tick(world, localPawn, myPos, hp, isDead);
    }
    if (!_blinkBtn.hidden || (_panelVisible && Config::Get().activeTab == 5 && _activeCustomSubTab == 2)) {
        [self applyBlinkBubbleStyle:Blink::IsActive() elapsed:Blink::GetElapsedSeconds()];
    }

    const bool needAntibanZero = cfg.aim.enabled || cfg.custom.enabled || cfg.trigger.enabled ||
                                 cfg.mem.ipadView || cfg.mem.hitX || cfg.mem.smallCrosshair ||
                                 cfg.mem.noWeaponShake || cfg.mem.noRecoil || cfg.mem.fastChute ||
                                 cfg.backtrack.enabled ||
                                 Blink::IsActive() || Blink::IsDraining();
    AutoHeal::Tick(world, pc, localPawn);
    if ((_frameTick & 3u) == 0u &&
        (cfg.antiban.blockSafeReports || cfg.antiban.blockFlowRecords || cfg.antiban.blockRiskyReports)) {
        UE4Names::InstallProcessEventGuard();
    }
    if (needAntibanZero || cfg.antiban.scrubDetailCounters) {
        if (localPawn) {
            Antiban::TickUE4AntiCheat(world, pc, needAntibanZero ? localPawn : 0);
        } else if (world || pc) {
            Antiban::TickUE4AntiCheat(world, pc, 0);
        }
    }
    if (localPawn) {
        Features::ApplyMemoryFeatures(world, pc, localPawn);
    }
    if ((_frameTick & 15u) == 0u) {
        Features::ApplySkinMod(world, pc, localPawn);
    }

    static std::vector<UE4::PlayerSnapshot> players;
    static std::vector<UE4::WorldObjectSnapshot> objs;
    FMinimalViewInfo pov{};
    int pCnt = 0, bCnt = 0;
    const bool needWorldCollect = cfg.player.enabled ||
                                  cfg.item.drawItem || cfg.item.drawTombBox ||
                                  cfg.item.drawAirdrop || cfg.item.drawVehicles ||
                                  cfg.player.grenadeWarning || cfg.player.grenadeTimer ||
                                  cfg.aim.enabled || cfg.custom.enabled || cfg.trigger.enabled ||
                                  cfg.backtrack.enabled ||
                                  cfg.hitmarker.enabled ||
                                  (Blink::IsActive() && cfg.blink.drawOriginMarker);
    bool hasWorld = needWorldCollect
        ? UE4::CollectWorld(W, H, _frameTick, players, objs, pCnt, bCnt, pov)
        : false;
    if (!needWorldCollect) {
        players.clear();
        objs.clear();
    }

    // Hit feedback state: floating damage numbers, crosshair hit marker, kill confirm, kill feed
    struct HitFloat { FVector worldPos; float amount; float remain; uint32_t spawnTick; bool killed; bool knocked; };
    struct KillFeedEntry { std::string name; uint32_t spawnTick; };
    static std::vector<HitFloat> s_hitFloats;
    static std::vector<KillFeedEntry> s_killFeed;
    static uint32_t s_hitMarkerUntil = 0;
    static uint32_t s_killConfirmUntil = 0;
    static uint32_t s_knockUntil = 0;
    static uint32_t s_localFireUntil = 0;
    static int32_t s_killConfirmCount = 0;
    const uint32_t hitMarkerTicks = 14u;
    const uint32_t killConfirmTicks = 72u;
    const uint32_t knockTicks = 46u;
    const uint32_t killFeedTicks = 150u;
    if (localPawn && (Mem::Read<uint8_t>(localPawn + Offsets::Char_bIsFiring) & 1)) {
        s_localFireUntil = _frameTick + (uint32_t)fmaxf(1.0f, cfg.hitmarker.fireWindowMs * 0.033f);
    }
    if (hasWorld && cfg.hitmarker.enabled) {
        const bool localFired = s_localFireUntil > _frameTick;
        for (const auto& ev : UE4::GetDamageEvents()) {
            if (cfg.hitmarker.damageNumbers && ev.amount > 0.0f) {
                s_hitFloats.push_back({ ev.worldPos, ev.amount, ev.remain, _frameTick, ev.killed, ev.knocked });
            }
            if (ev.killed) {
                if (cfg.hitmarker.killFeed) {
                    s_killFeed.push_back({ std::string(ev.name), _frameTick });
                    if (s_killFeed.size() > 5) s_killFeed.erase(s_killFeed.begin());
                }
                if (cfg.hitmarker.killConfirm) {
                    s_killConfirmUntil = _frameTick + killConfirmTicks;
                    s_killConfirmCount = UE4::GetKillCount();
                }
                if (localFired) s_hitMarkerUntil = _frameTick + hitMarkerTicks + 6u;
            } else if (ev.knocked) {
                if (cfg.hitmarker.knockIndicator) s_knockUntil = _frameTick + knockTicks;
                if (localFired) s_hitMarkerUntil = _frameTick + hitMarkerTicks + 3u;
            } else if (localFired) {
                s_hitMarkerUntil = _frameTick + hitMarkerTicks;
            }
        }
    }
    if (s_hitFloats.size() > 64) {
        s_hitFloats.erase(s_hitFloats.begin(), s_hitFloats.begin() + (s_hitFloats.size() - 64));
    }
    while (!s_killFeed.empty() && (_frameTick - s_killFeed.front().spawnTick) >= killFeedTicks) {
        s_killFeed.erase(s_killFeed.begin());
    }

    // Update Dual-Mode Backtrack (Client Rewind 0ms Self-Lag / Smart Asymmetric UDP)
    {
        bool myDead = false;
        bool myFiring = false;
        bool myADS = false;
        float myHp = -1.0f;
        if (localPawn) {
            uint8_t deadFlag = Mem::Read<uint8_t>(localPawn + Offsets::Char_bDead);
            myHp = Mem::Read<float>(localPawn + Offsets::Char_Health);
            myDead = ((deadFlag & 1u) != 0) || (myHp <= 0.0f);
            myFiring = (Mem::Read<uint8_t>(localPawn + Offsets::Char_bIsFiring) & 1) != 0;
            myADS = ((Mem::Read<uint8_t>(localPawn + 0x5D4) & 1) != 0) || (Mem::Read<uint8_t>(localPawn + 0x114C) != 0);
        }
        Backtrack::Tick(world, localPawn, players, pov, W, H, myFiring, myADS, myHp, myDead);
    }
    if (!_btBtn.hidden || (_panelVisible && Config::Get().activeTab == 5 && _activeCustomSubTab == 3)) {
        [self applyBacktrackStyle:cfg.backtrack.enabled holding:Backtrack::IsHolding() pkts:Backtrack::GetQueuedPacketCount()];
    }

    Features::AimTargetInfo zAim = Features::UpdateZoloAimbot(world, pc, localPawn, pov, players, W, H);
    Features::AimTargetInfo cAim = Features::UpdateTouchAimbot(localPawn, pov, players, W, H, g_hasRealCamTouch);
    Features::TriggerDecision trigDec = Features::UpdateTriggerbot(localPawn, pov, players, W, H, !g_activeRealTouches.empty());
    StepTriggerTap(trigDec, self, W, H, _panelVisible);

    // Pure synthetic touch injection into FIOSView (zero ProcessEvent / memory controller writes)
    if (cfg.custom.enabled && !_panelVisible && (std::fabsf(cAim.dx) > 0.01f || std::fabsf(cAim.dy) > 0.01f)) {
        StepSyntheticTouch(cAim.dx, cAim.dy, W, H);
    } else if (g_synthActive) {
        if (!cfg.custom.enabled || _panelVisible || ++g_synthIdleFrames >= 3) {
            EndSyntheticTouch();
        }
    }

    CGMutablePathRef boxPath    = CGPathCreateMutable();
    CGMutablePathRef boxOccPath = CGPathCreateMutable();
    CGMutablePathRef linePath   = CGPathCreateMutable();
    CGMutablePathRef bonePath   = CGPathCreateMutable();
    CGMutablePathRef boneOccPath= CGPathCreateMutable();
    CGMutablePathRef healthPath = CGPathCreateMutable();
    CGMutablePathRef alertPath  = CGPathCreateMutable();
    CGMutablePathRef aimPath    = CGPathCreateMutable();
    CGMutablePathRef blinkPath  = CGPathCreateMutable();
    CGMutablePathRef btPath     = CGPathCreateMutable();
    CGMutablePathRef hitPath    = CGPathCreateMutable();
    CGMutablePathRef airdropArrowPath = CGPathCreateMutable();
    CGMutablePathRef tombArrowPath    = CGPathCreateMutable();
    CGMutablePathRef vehArrowPath     = CGPathCreateMutable();

    int lblIdx = 0;
    auto pushLabel = [&](float x, float y, float lw, float lh, NSString *text, UIColor *col) {
        if (lblIdx >= (int)_textPool.count) return;
        UILabel *l = _textPool[lblIdx++];
        CGFloat nx = floorf((x - lw * 0.5f) * 2.0f) * 0.5f;
        CGFloat ny = floorf(y * 2.0f) * 0.5f;
        CGRect cur = l.frame;
        if (fabs(cur.origin.x - nx) > 0.5f || fabs(cur.origin.y - ny) > 0.5f ||
            cur.size.width != lw || cur.size.height != lh) {
            l.frame = CGRectMake(nx, ny, lw, lh);
        }
        if (![l.text isEqualToString:text]) l.text = text;
        if (l.textColor != col) l.textColor = col;
        if (l.hidden) l.hidden = NO;
    };

    auto addEdgeArrow = [](CGMutablePathRef path, const FVector2D& pos, float yawDeg) {
        constexpr float DEG2RAD = 3.14159265358979323846f / 180.0f;
        float rad = (yawDeg - 90.0f) * DEG2RAD;
        float cx = pos.X;
        float cy = pos.Y;
        CGPathMoveToPoint(path, nullptr, cx + std::cosf(rad) * 13.0f, cy + std::sinf(rad) * 13.0f);
        CGPathAddLineToPoint(path, nullptr, cx + std::cosf(rad + 2.45f) * 11.0f, cy + std::sinf(rad + 2.45f) * 11.0f);
        CGPathAddLineToPoint(path, nullptr, cx + std::cosf(rad - 2.45f) * 11.0f, cy + std::sinf(rad - 2.45f) * 11.0f);
        CGPathCloseSubpath(path);
    };

    if (hasWorld && cfg.player.enabled) {
        for (const auto& p : players) {
            if (p.offscreenArrow && cfg.player.arrow360) addEdgeArrow(alertPath, p.arrowPos, p.arrowYaw);
            if (!p.onScreen) continue;

            float dy = std::fabsf(p.screenFeet.Y - p.screenHead.Y);
            float topY = p.screenHead.Y - 0.25f * dy;
            float botY = p.screenFeet.Y + 1.25f * dy;
            float boxH = fmax(8.0f, botY - topY);
            float boxW = boxH * 0.7f;
            float leftX = p.screenHead.X - boxW * 0.5f;
            float rightX = leftX + boxW;

            if (cfg.player.box) {
                CGMutablePathRef bp = p.isVisible ? boxPath : boxOccPath;
                float cw = boxW * 0.25f;
                float ch = boxH * 0.25f;
                AddLineSeg(bp, leftX, topY, leftX + cw, topY);
                AddLineSeg(bp, leftX, topY, leftX, topY + ch);
                AddLineSeg(bp, rightX - cw, topY, rightX, topY);
                AddLineSeg(bp, rightX, topY, rightX, topY + ch);
                AddLineSeg(bp, leftX, topY + boxH, leftX + cw, topY + boxH);
                AddLineSeg(bp, leftX, topY + boxH - ch, leftX, topY + boxH);
                AddLineSeg(bp, rightX - cw, topY + boxH, rightX, topY + boxH);
                AddLineSeg(bp, rightX, topY + boxH - ch, rightX, topY + boxH);
            }
            if (cfg.player.line) {
                float lineBot = (p.screenHead.Y > 1.0f) ? (p.screenHead.Y - 30.0f) : 1.0f;
                AddLineSeg(linePath, W * 0.5f, 34.0f, p.screenHead.X, lineBot);
            }
            if (cfg.player.bone && p.bonesValid) {
                DrawBoneLink(bonePath, boneOccPath, p, UE4::B_HEAD, UE4::B_NECK);
                DrawBoneLink(bonePath, boneOccPath, p, UE4::B_NECK, UE4::B_CHEST);
                DrawBoneLink(bonePath, boneOccPath, p, UE4::B_CHEST, UE4::B_PELVIS);
                DrawBoneLink(bonePath, boneOccPath, p, UE4::B_NECK, UE4::B_R_UPPERARM);
                DrawBoneLink(bonePath, boneOccPath, p, UE4::B_R_UPPERARM, UE4::B_R_FOREARM);
                DrawBoneLink(bonePath, boneOccPath, p, UE4::B_R_FOREARM, UE4::B_R_HAND);
                DrawBoneLink(bonePath, boneOccPath, p, UE4::B_NECK, UE4::B_L_UPPERARM);
                DrawBoneLink(bonePath, boneOccPath, p, UE4::B_L_UPPERARM, UE4::B_L_FOREARM);
                DrawBoneLink(bonePath, boneOccPath, p, UE4::B_L_FOREARM, UE4::B_L_HAND);
                DrawBoneLink(bonePath, boneOccPath, p, UE4::B_PELVIS, UE4::B_R_THIGH);
                DrawBoneLink(bonePath, boneOccPath, p, UE4::B_R_THIGH, UE4::B_R_CALF);
                DrawBoneLink(bonePath, boneOccPath, p, UE4::B_R_CALF, UE4::B_R_FOOT);
                DrawBoneLink(bonePath, boneOccPath, p, UE4::B_PELVIS, UE4::B_L_THIGH);
                DrawBoneLink(bonePath, boneOccPath, p, UE4::B_L_THIGH, UE4::B_L_CALF);
                DrawBoneLink(bonePath, boneOccPath, p, UE4::B_L_CALF, UE4::B_L_FOOT);
            }
            float barW = fmax(68.0f, fmin(140.0f, boxW * 1.12f));
            float barH = fmax(15.0f, fmin(22.0f, boxH * 0.08f));
            float barX = p.screenHead.X - barW * 0.5f;
            float barY = topY - barH - 8.0f;
            if (cfg.player.health) {
                float pct = fmax(0.0f, fmin(1.0f, p.health / (p.healthMax > 1.0f ? p.healthMax : 100.0f)));
                float fillW = barW * pct;
                CGPathAddRect(healthPath, nullptr, CGRectMake(barX, barY, barW, 4.0f));
                if (fillW > 1.0f) {
                    AddLineSeg(healthPath, barX, barY + 2.0f, barX + fillW, barY + 2.0f);
                }
            }
            if (cfg.player.name || cfg.player.distance) {
                NSMutableString *s = [NSMutableString string];
                if (cfg.player.name) [s appendFormat:@"%s", p.name];
                if (cfg.player.distance) [s appendFormat:@" [%.0fm]", p.distanceMeters];
                UIColor *c = p.isTeammate ? [UIColor colorWithRed:0.35f green:0.95f blue:0.45f alpha:1.0f]
                             : (p.isBot ? [UIColor cyanColor]
                             : (p.isVisible ? [UIColor whiteColor]
                             : [UIColor colorWithRed:1.0f green:0.85f blue:0.35f alpha:1.0f]));
                pushLabel(p.screenHead.X, barY - 14.0f, 150.0f, 13.0f, s, c);
            }
            if (cfg.player.weapon && p.weaponName[0]) {
                pushLabel(p.screenHead.X, topY + boxH + 2.0f, 110.0f, 12.0f, [NSString stringWithUTF8String:p.weaponName], [UIColor colorWithRed:1.0f green:0.82f blue:0.35f alpha:1.0f]);
            }
            if (cfg.player.armorLv || cfg.player.ammo || cfg.player.reload || cfg.player.ads) {
                NSMutableString *ks = [NSMutableString string];
                if (cfg.player.armorLv) {
                    if (p.helmetLv > 0) [ks appendFormat:@"H%d ", (int)p.helmetLv];
                    if (p.armorLv > 0) [ks appendFormat:@"V%d ", (int)p.armorLv];
                    if (p.bagLv > 0) [ks appendFormat:@"B%d ", (int)p.bagLv];
                }
                if (cfg.player.ammo && p.ammoMax > 0) [ks appendFormat:@"%d/%d ", (int)p.ammoClip, (int)p.ammoMax];
                if (cfg.player.reload && p.isReloading) [ks appendString:@"RLD "];
                if (cfg.player.ads && p.isADS) [ks appendString:@"ADS "];
                if (ks.length > 0) {
                    while ([ks hasSuffix:@" "]) [ks deleteCharactersInRange:NSMakeRange(ks.length - 1, 1)];
                    float ksY = (cfg.player.weapon && p.weaponName[0]) ? (topY + boxH + 15.0f) : (topY + boxH + 2.0f);
                    pushLabel(p.screenHead.X, ksY, 130.0f, 12.0f, ks, [UIColor colorWithRed:0.72f green:0.90f blue:1.0f alpha:1.0f]);
                }
            }
        }
    }

    if (hasWorld) {
        for (const auto& o : objs) {
            if (o.offscreenArrow) {
                CGMutablePathRef arrowPath = (o.kind == UE4::OBJ_AIRDROP) ? airdropArrowPath
                    : (o.kind == UE4::OBJ_VEHICLE) ? vehArrowPath : tombArrowPath;
                addEdgeArrow(arrowPath, o.arrowPos, o.arrowYaw);
                continue;
            }
            if (o.kind == UE4::OBJ_GRENADE) {
                float fuseRemain = o.fuseRemain;
                if (fuseRemain > 0.0f) {
                    double nowSec = std::chrono::duration<double>(std::chrono::steady_clock::now().time_since_epoch()).count();
                    fuseRemain -= static_cast<float>(nowSec - o.sampleTimeSec);
                    if (fuseRemain < 0.0f) fuseRemain = 0.0f;
                }
                CGPathAddEllipseInRect(alertPath, nullptr, CGRectMake(o.screenPos.X - 10, o.screenPos.Y - 10, 20, 20));
                NSString *gLbl = (cfg.player.grenadeTimer && fuseRemain > 0.0f)
                    ? [NSString stringWithFormat:@"%s %.1fs (%.0fm)", o.label, fuseRemain, o.distanceMeters]
                    : [NSString stringWithFormat:@"%s (%.0fm)", o.label, o.distanceMeters];
                pushLabel(o.screenPos.X, o.screenPos.Y - 22.0f, 130.0f, 13.0f, gLbl, [UIColor redColor]);

                if (cfg.player.grenadeTimer && o.blastRadiusCm > 1.0f) {
                    // Expanding blast-radius ring around the grenade (grows as the fuse burns down)
                    float total = o.fuseTotal > 0.1f ? o.fuseTotal : 3.0f;
                    float elapsed = (fuseRemain >= 0.0f) ? (total - fuseRemain) : total;
                    float ratio = fmaxf(0.05f, fminf(1.0f, elapsed / total));
                    float radius = o.blastRadiusCm * ratio;
                    constexpr int kRingSeg = 24;
                    constexpr float kTwoPi = 6.28318530718f;
                    FVector2D prev{};
                    bool prevOk = false;
                    for (int i = 0; i <= kRingSeg; ++i) {
                        float a = static_cast<float>(i) / static_cast<float>(kRingSeg) * kTwoPi;
                        FVector wp = { o.worldPos.X + std::cosf(a) * radius, o.worldPos.Y + std::sinf(a) * radius, o.worldPos.Z };
                        FVector2D sp{};
                        bool ok = WorldToScreen(wp, pov, W, H, sp);
                        if (ok && prevOk) AddLineSeg(alertPath, prev.X, prev.Y, sp.X, sp.Y);
                        prev = sp;
                        prevOk = ok;
                    }
                    // Predicted trajectory arc + landing marker
                    if (o.landingValid && o.trajCount >= 2) {
                        FVector2D prevT{};
                        bool prevTOk = false;
                        for (int i = 0; i < o.trajCount; ++i) {
                            FVector2D ts{};
                            bool ok = WorldToScreen(o.trajPts[i], pov, W, H, ts);
                            if (ok && prevTOk) AddLineSeg(alertPath, prevT.X, prevT.Y, ts.X, ts.Y);
                            prevT = ts;
                            prevTOk = ok;
                        }
                        FVector2D landScr{};
                        if (WorldToScreen(o.landingPos, pov, W, H, landScr)) {
                            AddLineSeg(alertPath, landScr.X - 8.0f, landScr.Y, landScr.X + 8.0f, landScr.Y);
                            AddLineSeg(alertPath, landScr.X, landScr.Y - 8.0f, landScr.X, landScr.Y + 8.0f);
                            pushLabel(landScr.X, landScr.Y + 8.0f, 80.0f, 12.0f, @"LAND",
                                      [UIColor colorWithRed:1.0f green:0.55f blue:0.20f alpha:1.0f]);
                        }
                    }
                }
            } else if (o.kind == UE4::OBJ_VEHICLE) {
                static const char* kVehHealthNames[5] = { "Good", "Smoking", "Burning", "Destroyed", "Exploded" };
                UIColor *oc = [UIColor colorWithRed:((o.colorHex >> 16) & 0xFF) / 255.f
                                              green:((o.colorHex >> 8) & 0xFF) / 255.f
                                               blue:(o.colorHex & 0xFF) / 255.f alpha:1.0f];
                NSMutableString *s = [NSMutableString stringWithFormat:@"%s [%.0fm]", o.label, o.distanceMeters];
                if (cfg.item.vehTelemetry) {
                    if (cfg.item.vehSpeed) [s appendFormat:@" %.0fkm/h", o.speedKmh];
                    if (cfg.item.vehOccupants) [s appendFormat:@" Occ:%u", (unsigned)o.occupants];
                    if (cfg.item.vehHealthBar && o.healthState >= 0 && o.healthState <= 4)
                        [s appendFormat:@" %s", kVehHealthNames[o.healthState]];
                }
                pushLabel(o.screenPos.X, o.screenPos.Y - 6.0f, 160.0f, 12.0f, s, oc);
                if (cfg.item.vehTelemetry && cfg.item.vehHealthBar && o.healthState >= 0 && o.healthState <= 4) {
                    float hw = 70.0f, hh = 4.0f;
                    float hx = o.screenPos.X - hw * 0.5f;
                    float hy = o.screenPos.Y + 8.0f;
                    float pct = (o.healthState == 0) ? 1.0f : (o.healthState == 1) ? 0.75f
                              : (o.healthState == 2) ? 0.45f : (o.healthState == 3) ? 0.20f : 0.0f;
                    CGPathAddRect(healthPath, nullptr, CGRectMake(hx, hy, hw, hh));
                    if (pct > 0.0f) {
                        AddLineSeg(healthPath, hx, hy + hh * 0.5f, hx + hw * pct, hy + hh * 0.5f);
                    }
                }
            } else {
                UIColor *oc = [UIColor colorWithRed:((o.colorHex >> 16) & 0xFF) / 255.f
                                              green:((o.colorHex >> 8) & 0xFF) / 255.f
                                               blue:(o.colorHex & 0xFF) / 255.f alpha:1.0f];
                pushLabel(o.screenPos.X, o.screenPos.Y - 6.0f, 120.0f, 12.0f,
                          [NSString stringWithFormat:@"%s [%.0fm]", o.label, o.distanceMeters], oc);
            }
        }
    }

    if (cfg.custom.enabled) {
        if (cfg.custom.drawFov) {
            float r = cfg.custom.fovRadius;
            CGPathAddEllipseInRect(aimPath, nullptr, CGRectMake(W * 0.5f - r, H * 0.5f - r, r * 2.0f, r * 2.0f));
        }
        if (cfg.custom.drawTargetLine && cAim.hasTarget) {
            AddLineSeg(aimPath, W * 0.5f, H * 0.5f, cAim.targetScreen.X, cAim.targetScreen.Y);
        }
    }
    if (cfg.aim.enabled) {
        if (cfg.aim.drawFov) {
            float r = cfg.aim.fov;
            CGPathAddEllipseInRect(aimPath, nullptr, CGRectMake(W * 0.5f - r, H * 0.5f - r, r * 2.0f, r * 2.0f));
        }
        if (cfg.aim.drawTargetLine && zAim.hasTarget) {
            AddLineSeg(aimPath, W * 0.5f, H * 0.5f, zAim.targetScreen.X, zAim.targetScreen.Y);
        }
    }
    if (cfg.trigger.enabled && cfg.trigger.drawIndicator && trigDec.armed) {
        float trR = trigDec.wantTap ? 8.5f : 5.0f;
        CGPathAddEllipseInRect(aimPath, nullptr, CGRectMake(W * 0.5f - trR, H * 0.5f - trR, trR * 2.0f, trR * 2.0f));
    }

    if (hasWorld && Blink::IsActive() && !Blink::IsInPulseGap() && cfg.blink.drawOriginMarker) {
        FVector anchor = Blink::GetAnchorPos();
        FVector2D anchorScr{};
        if (WorldToScreen(anchor, pov, W, H, anchorScr)) {
            CGPathAddEllipseInRect(blinkPath, nullptr, CGRectMake(anchorScr.X - 10.0f, anchorScr.Y - 10.0f, 20.0f, 20.0f));
            AddLineSeg(blinkPath, anchorScr.X - 6.0f, anchorScr.Y, anchorScr.X + 6.0f, anchorScr.Y);
            AddLineSeg(blinkPath, anchorScr.X, anchorScr.Y - 6.0f, anchorScr.X, anchorScr.Y + 6.0f);
            pushLabel(anchorScr.X, anchorScr.Y - 24.0f, 125.0f, 13.0f,
                      [NSString stringWithFormat:@"BLINK (%.1fs | %d pkts)", Blink::GetElapsedSeconds(), Blink::GetQueuedPacketCount()],
                      [UIColor colorWithRed:0.25f green:0.95f blue:1.0f alpha:1.0f]);
        }
        const auto& trail = Blink::GetTrail();
        if (trail.size() >= 2) {
            FVector2D prevScr{};
            bool prevOk = WorldToScreen(trail[0], pov, W, H, prevScr);
            for (size_t ti = 1; ti < trail.size(); ++ti) {
                FVector2D curScr{};
                bool curOk = WorldToScreen(trail[ti], pov, W, H, curScr);
                if (prevOk && curOk) {
                    AddLineSeg(blinkPath, prevScr.X, prevScr.Y, curScr.X, curScr.Y);
                }
                prevScr = curScr;
                prevOk = curOk;
            }
        }
    }

    // Backtrack visual ghost marker:
    // - Style 0 (Client Rewind): draws exact recorded historical hitbox ghost (last visible / optimal pos) + link to live body
    // - Style 1 (Smart UDP Delay): draws lagged hitbox diamond + projected real server position vector
    if (hasWorld && cfg.backtrack.enabled && cfg.backtrack.drawGhost) {
        if (cfg.backtrack.style == 0) {
            const auto& visList = Backtrack::GetRewindVisuals();
            for (const auto& rv : visList) {
                FVector ghostChest = { rv.rewindPos.X, rv.rewindPos.Y, rv.rewindPos.Z + 40.0f };
                FVector liveChest  = { rv.livePos.X,   rv.livePos.Y,   rv.livePos.Z   + 40.0f };
                FVector2D gScr{}, lScr{};
                if (WorldToScreen(ghostChest, pov, W, H, gScr)) {
                    float sz = rv.activeRewind ? 9.5f : 6.5f;
                    CGPathMoveToPoint(btPath, nullptr, gScr.X, gScr.Y - sz);
                    CGPathAddLineToPoint(btPath, nullptr, gScr.X + sz, gScr.Y);
                    CGPathAddLineToPoint(btPath, nullptr, gScr.X, gScr.Y + sz);
                    CGPathAddLineToPoint(btPath, nullptr, gScr.X - sz, gScr.Y);
                    CGPathCloseSubpath(btPath);
                    if (WorldToScreen(liveChest, pov, W, H, lScr)) {
                        AddLineSeg(btPath, gScr.X, gScr.Y, lScr.X, lScr.Y);
                        CGPathAddEllipseInRect(btPath, nullptr, CGRectMake(lScr.X - 3.0f, lScr.Y - 3.0f, 6.0f, 6.0f));
                    }
                }
            }
        } else if (Backtrack::IsHolding()) {
            float delaySec = static_cast<float>(Backtrack::GetActiveDelayMs()) * 0.001f;
            for (const auto& p : players) {
                if (!p.onScreen || p.isTeammate || p.isKnocked || p.distanceMeters > cfg.backtrack.maxRangeM) continue;
                float vSq = p.velocity.X * p.velocity.X + p.velocity.Y * p.velocity.Y;
                if (vSq < 2500.0f) continue;
                FVector chest = p.bones[UE4::B_CHEST];
                FVector estReal = {
                    chest.X + p.velocity.X * delaySec,
                    chest.Y + p.velocity.Y * delaySec,
                    chest.Z + p.velocity.Z * delaySec
                };
                FVector2D lagScr{}, realScr{};
                if (WorldToScreen(chest, pov, W, H, lagScr) && WorldToScreen(estReal, pov, W, H, realScr)) {
                    CGPathMoveToPoint(btPath, nullptr, lagScr.X, lagScr.Y - 7.0f);
                    CGPathAddLineToPoint(btPath, nullptr, lagScr.X + 7.0f, lagScr.Y);
                    CGPathAddLineToPoint(btPath, nullptr, lagScr.X, lagScr.Y + 7.0f);
                    CGPathAddLineToPoint(btPath, nullptr, lagScr.X - 7.0f, lagScr.Y);
                    CGPathCloseSubpath(btPath);
                    AddLineSeg(btPath, lagScr.X, lagScr.Y, realScr.X, realScr.Y);
                    CGPathAddEllipseInRect(btPath, nullptr, CGRectMake(realScr.X - 3.0f, realScr.Y - 3.0f, 6.0f, 6.0f));
                }
            }
        }
    }

    // Hit feedback: floating damage numbers, crosshair hit marker, kill confirm
    CGFloat hitMarkerOpacity = 0.0f;
    UIColor *hitMarkerColor = [UIColor whiteColor];
    if (cfg.hitmarker.enabled) {
        uint32_t durTicks = (uint32_t)fmaxf(12.0f, fminf(240.0f, cfg.hitmarker.durationMs * 0.06f));
        for (size_t i = 0; i < s_hitFloats.size(); ) {
            const HitFloat& hf = s_hitFloats[i];
            uint32_t age = _frameTick - hf.spawnTick;
            if (age >= durTicks) {
                s_hitFloats[i] = s_hitFloats.back();
                s_hitFloats.pop_back();
                continue;
            }
            FVector2D sp{};
            if (hasWorld && WorldToScreen(hf.worldPos, pov, W, H, sp)) {
                float t = (float)age / (float)durTicks;
                float alpha = (t < 0.65f) ? 1.0f : fmaxf(0.0f, 1.0f - (t - 0.65f) / 0.35f);
                UIColor *col = hf.killed
                    ? [UIColor colorWithRed:1.0f green:0.30f blue:0.26f alpha:alpha]
                    : hf.knocked
                        ? [UIColor colorWithRed:1.0f green:0.78f blue:0.25f alpha:alpha]
                        : [UIColor colorWithRed:1.0f green:0.93f blue:0.55f alpha:alpha];
                NSString *txt = nil;
                if (hf.killed) {
                    txt = hf.amount > 0.0f ? [NSString stringWithFormat:@"%.0f  KILL", hf.amount] : @"KILL";
                } else if (hf.knocked) {
                    txt = hf.amount > 0.0f ? [NSString stringWithFormat:@"%.0f  KNOCK", hf.amount] : @"KNOCK";
                } else {
                    txt = [NSString stringWithFormat:@"%.0f  HP%.0f", hf.amount, hf.remain];
                }
                pushLabel(sp.X, sp.Y - 18.0f - t * 42.0f, 96.0f, 14.0f, txt, col);
            }
            ++i;
        }
        if (cfg.hitmarker.hitMarker && s_hitMarkerUntil > _frameTick) {
            uint32_t rem = s_hitMarkerUntil - _frameTick;
            float t = 1.0f - fminf(1.0f, (float)rem / (float)(hitMarkerTicks + 6u));
            float ms = cfg.hitmarker.markerSize;
            float gap = (5.0f + t * 4.0f) * ms;
            float len = (10.0f - t * 4.0f) * ms;
            float cx = W * 0.5f, cy = H * 0.5f;
            for (int q = 0; q < 4; ++q) {
                float sx = (q == 0 || q == 2) ? -1.0f : 1.0f;
                float sy = (q < 2) ? -1.0f : 1.0f;
                AddLineSeg(hitPath, cx + sx * gap, cy + sy * gap,
                           cx + sx * (gap + len), cy + sy * (gap + len));
            }
            hitMarkerOpacity = fmaxf(0.0f, 1.0f - t * t);
            if (s_killConfirmUntil > _frameTick) {
                hitMarkerColor = [UIColor colorWithRed:1.0f green:0.26f blue:0.22f alpha:1.0f];
            }
        }
        if (cfg.hitmarker.killConfirm && s_killConfirmUntil > _frameTick) {
            uint32_t rem = s_killConfirmUntil - _frameTick;
            float t = 1.0f - (float)rem / (float)killConfirmTicks;
            float alpha = (t < 0.6f) ? 1.0f : fmaxf(0.0f, 1.0f - (t - 0.6f) / 0.4f);
            pushLabel(W * 0.5f, H * 0.5f + 42.0f + t * 10.0f, 150.0f, 15.0f,
                      [NSString stringWithFormat:@"KILL CONFIRMED  x%d", s_killConfirmCount],
                      [UIColor colorWithRed:1.0f green:0.30f blue:0.26f alpha:alpha]);
        } else if (cfg.hitmarker.knockIndicator && s_knockUntil > _frameTick) {
            uint32_t rem = s_knockUntil - _frameTick;
            float t = 1.0f - (float)rem / (float)knockTicks;
            float alpha = (t < 0.6f) ? 1.0f : fmaxf(0.0f, 1.0f - (t - 0.6f) / 0.4f);
            pushLabel(W * 0.5f, H * 0.5f + 42.0f + t * 10.0f, 150.0f, 15.0f,
                      @"KNOCKED DOWN",
                      [UIColor colorWithRed:1.0f green:0.78f blue:0.25f alpha:alpha]);
        }
        if (cfg.hitmarker.killFeed) {
            float fy = H * 0.16f;
            for (const auto& kf : s_killFeed) {
                uint32_t age = _frameTick - kf.spawnTick;
                if (age >= killFeedTicks) continue;
                float t = (float)age / (float)killFeedTicks;
                float alpha = (t < 0.75f) ? 1.0f : fmaxf(0.0f, 1.0f - (t - 0.75f) / 0.25f);
                pushLabel(W * 0.5f, fy, 220.0f, 14.0f,
                          [NSString stringWithFormat:@"You killed %s", kf.name.c_str()],
                          [UIColor colorWithRed:1.0f green:0.42f blue:0.36f alpha:alpha]);
                fy += 18.0f;
            }
        }
    }

    UE4::ZoneInfo zoneInfo{};
    if (cfg.zone.enabled && world && localPawn) {
        float lp[3]{};
        if (UE4Names::GetActorWorldPos(localPawn, lp)) {
            FVector lpPos{ lp[0], lp[1], lp[2] };
            UE4::GetZoneInfo(world, lpPos, zoneInfo);
        }
    }

    [CATransaction begin];
    [CATransaction setDisableActions:YES];
    for (int i = lblIdx; i < _prevLblCount && i < (int)_textPool.count; ++i) _textPool[i].hidden = YES;
    _prevLblCount = lblIdx;
    _espBoxLayer.path    = boxPath;
    _espBoxOccLayer.path = boxOccPath;
    _espLineLayer.path   = linePath;
    _espBoneLayer.path   = bonePath;
    _espBoneOccLayer.path= boneOccPath;
    _espHealthLayer.path = healthPath;
    _espAlertLayer.path  = alertPath;
    _aimFovLayer.path    = aimPath;
    _blinkLayer.path     = blinkPath;
    _backtrackLayer.path = btPath;
    _hitMarkerLayer.path = hitPath;
    _hitMarkerLayer.opacity = hitMarkerOpacity;
    _hitMarkerLayer.strokeColor = hitMarkerColor.CGColor;
    _espItemArrowAirdropLayer.path = airdropArrowPath;
    _espItemArrowTombLayer.path    = tombArrowPath;
    _espItemArrowVehLayer.path     = vehArrowPath;

    _enemyCountLabel.hidden = !(cfg.player.enabled && cfg.player.enemyCount);
    if (!_enemyCountLabel.hidden) {
        if (hasWorld) {
            _enemyCountLabel.text = [NSString stringWithFormat:@"Players: %d   Bots: %d", pCnt, bCnt];
        } else if (!world) {
            _enemyCountLabel.text = @"Waiting World (GWorld=0)";
        } else if (!pc) {
            _enemyCountLabel.text = @"In Lobby (No PC)";
        } else {
            _enemyCountLabel.text = @"Waiting Match (No POV/Actors)";
        }
    }
    _zoneInfoLabel.hidden = !cfg.zone.enabled;
    if (!_zoneInfoLabel.hidden) {
        if (zoneInfo.valid) {
            auto edgeStr = [](float d) -> NSString * {
                return d >= 0.0f ? [NSString stringWithFormat:@"OUT %.0fm", d]
                                 : [NSString stringWithFormat:@"IN %.0fm", -d];
            };
            NSString *timer = @"--:--";
            if (zoneInfo.timeLeftSec >= 0.0f) {
                int sec = (int)zoneInfo.timeLeftSec;
                timer = [NSString stringWithFormat:@"%d:%02d", sec / 60, sec % 60];
            }
            NSString *blueStr = zoneInfo.blueValid ? edgeStr(zoneInfo.fromBlueEdgeM) : @"-";
            NSString *whiteStr = zoneInfo.whiteValid ? edgeStr(zoneInfo.fromWhiteEdgeM) : @"-";
            _zoneInfoLabel.text = [NSString stringWithFormat:@"Zone %d  |  Next %@\nBlue %@  |  White %@",
                                   zoneInfo.circleIndex, timer, blueStr, whiteStr];
        } else {
            _zoneInfoLabel.text = @"Zone info unavailable";
        }
    }

    if ((_frameTick & 15u) == 0u) {
        UE4Names::ReportBlockStats st = UE4Names::GetReportBlockStats();
        _guardStatusLabel.hidden = (st.total == 0);
        if (st.total) {
            NSString *txt = (st.topName && st.topName[0])
                ? [NSString stringWithFormat:@"Blocked reports: %llu (top %s x%u)",
                   (unsigned long long)st.total, st.topName, st.topCount]
                : [NSString stringWithFormat:@"Blocked reports: %llu", (unsigned long long)st.total];
            if (![_guardStatusLabel.text isEqualToString:txt]) _guardStatusLabel.text = txt;
        }
    }
    if (_panelVisible && Config::Get().activeTab == 6 && !_consolePaused && (_frameTick % 20u) == 0u) {
        [self refreshConsoleIfNeeded:NO];
    }
    [CATransaction commit];

    CGPathRelease(boxPath);
    CGPathRelease(boxOccPath);
    CGPathRelease(linePath);
    CGPathRelease(bonePath);
    CGPathRelease(boneOccPath);
    CGPathRelease(healthPath);
    CGPathRelease(alertPath);
    CGPathRelease(aimPath);
    CGPathRelease(blinkPath);
    CGPathRelease(btPath);
    CGPathRelease(hitPath);
    CGPathRelease(airdropArrowPath);
    CGPathRelease(tombArrowPath);
    CGPathRelease(vehArrowPath);
}

@end

static UISceneOverlayHostView *g_overlayView = nil;
static __weak UIWindow *g_attachedWindow = nil;
static CADisplayTouchObserver *g_touchObserver = nil;

static void EnsureOverlayAttached() {
    UIWindow *win = FindActiveKeyWindow();
    if (!win) return;

    if (!g_overlayView) {
        g_overlayView = [[UISceneOverlayHostView alloc] initWithFrame:win.bounds];
        g_overlayView.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    }

    if (g_attachedWindow != win || g_overlayView.superview != win) {
        if (g_attachedWindow && g_touchObserver) {
            [g_attachedWindow removeGestureRecognizer:g_touchObserver];
        }
        g_touchObserver = [[CADisplayTouchObserver alloc] init];
        [win addGestureRecognizer:g_touchObserver];
        g_overlayView.frame = win.bounds;
        [win addSubview:g_overlayView];
        g_attachedWindow = win;
    } else if (win.subviews.lastObject != g_overlayView) {
        [win bringSubviewToFront:g_overlayView];
    }

    if (!CGRectEqualToRect(g_overlayView.frame, win.bounds)) {
        g_overlayView.frame = win.bounds;
    }
}

static void AttachOverlayWhenReady() {
    static dispatch_source_t s_attachTimer = nullptr;
    if (s_attachTimer) return;
    s_attachTimer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, dispatch_get_main_queue());
    if (!s_attachTimer) return;
    dispatch_source_set_timer(s_attachTimer,
                              dispatch_time(DISPATCH_TIME_NOW, (int64_t)(0.8 * NSEC_PER_SEC)),
                              (uint64_t)(1.5 * NSEC_PER_SEC),
                              (uint64_t)(0.2 * NSEC_PER_SEC));
    dispatch_source_set_event_handler(s_attachTimer, ^{
        EnsureOverlayAttached();
    });
    dispatch_resume(s_attachTimer);
}

__attribute__((constructor))
static void InitCheatDylib() {
    // Apply anogs hooks, C/sysctl/uname/dyld hooks, and ObjC spoofers at dyld load.
    // No UIApplication/UITouch method swizzles are installed.
    // Marker files inside the .app bundle disable layers for isolation testing:
    //   antiban_off, antiban_no_slots, antiban_no_rebind, antiban_no_objc, overlay_off
    Antiban::InitOnLoad();
    Config::LoadPersisted();
    if (!Antiban::HasBundleMarker("overlay_off")) {
        AttachOverlayWhenReady();
    }
}
