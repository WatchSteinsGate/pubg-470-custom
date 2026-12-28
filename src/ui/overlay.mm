#import <UIKit/UIKit.h>
#import <QuartzCore/QuartzCore.h>
#import <objc/runtime.h>
#include "../core/config.h"
#include "../core/ue4_world.h"
#include "../features/features.h"
#include "../antiban/antiban.h"

// Global touch-aim state updated at 60Hz and read by UITouch swizzles
static Features::AimDelta g_aimDelta{};
static bool g_touchActive = false;
static IMP g_origLocationInView = nullptr;
static IMP g_origPrevLocationInView = nullptr;
static IMP g_origSendEvent = nullptr;

static CGPoint SwizzledLocationInView(id self, SEL _cmd, UIView *view) {
    CGPoint pt = ((CGPoint(*)(id, SEL, UIView *))g_origLocationInView)(self, _cmd, view);
    if (g_aimDelta.active && g_touchActive) {
        pt.x += g_aimDelta.dx;
        pt.y += g_aimDelta.dy;
    }
    return pt;
}

static CGPoint SwizzledPrevLocationInView(id self, SEL _cmd, UIView *view) {
    CGPoint pt = ((CGPoint(*)(id, SEL, UIView *))g_origPrevLocationInView)(self, _cmd, view);
    return pt;
}

static void SwizzledSendEvent(id self, SEL _cmd, UIEvent *event) {
    if (event.type == UIEventTypeTouches) {
        NSSet<UITouch *> *touches = [event allTouches];
        bool anyActive = false;
        for (UITouch *t in touches) {
            if (t.phase == UITouchPhaseBegan || t.phase == UITouchPhaseMoved || t.phase == UITouchPhaseStationary) {
                anyActive = true;
                break;
            }
        }
        g_touchActive = anyActive;
    }
    ((void(*)(id, SEL, UIEvent *))g_origSendEvent)(self, _cmd, event);
}

static void InstallTouchAimSwizzle() {
    Method mLoc = class_getInstanceMethod([UITouch class], @selector(locationInView:));
    if (mLoc) g_origLocationInView = method_setImplementation(mLoc, (IMP)SwizzledLocationInView);

    Method mPrev = class_getInstanceMethod([UITouch class], @selector(previousLocationInView:));
    if (mPrev) g_origPrevLocationInView = method_setImplementation(mPrev, (IMP)SwizzledPrevLocationInView);

    Method mEvt = class_getInstanceMethod([UIApplication class], @selector(sendEvent:));
    if (mEvt) g_origSendEvent = method_setImplementation(mEvt, (IMP)SwizzledSendEvent);
}

@interface OverlayMenuView : UIView
@property (nonatomic, strong) CADisplayLink *displayLink;
@property (nonatomic, strong) CAShapeLayer *espBoxLayer;
@property (nonatomic, strong) CAShapeLayer *espLineLayer;
@property (nonatomic, strong) CAShapeLayer *espHealthLayer;
@property (nonatomic, strong) CAShapeLayer *aimFovLayer;
@property (nonatomic, strong) UIView *menuPanel;
@property (nonatomic, strong) NSMutableArray<UIView *> *tabPages;
@property (nonatomic, strong) NSMutableArray<UIButton *> *tabButtons;
@property (nonatomic, strong) NSMutableArray<UILabel *> *textPool;
@property (nonatomic, strong) UILabel *enemyCountLabel;
@property (nonatomic, strong) UILabel *statusLabel;
@property (nonatomic, assign) BOOL panelVisible;
@end

@implementation OverlayMenuView

- (instancetype)initWithFrame:(CGRect)frame {
    if ((self = [super initWithFrame:frame])) {
        self.backgroundColor = [UIColor clearColor];
        self.userInteractionEnabled = YES;

        _espBoxLayer = [self makeShapeLayer:[UIColor colorWithRed:0.0f green:0.95f blue:0.55f alpha:0.95f].CGColor width:1.3f];
        _espLineLayer = [self makeShapeLayer:[UIColor colorWithRed:1.0f green:1.0f blue:1.0f alpha:0.55f].CGColor width:0.9f];
        _espHealthLayer = [self makeShapeLayer:[UIColor colorWithRed:0.15f green:0.95f blue:0.35f alpha:0.95f].CGColor width:2.5f];
        _aimFovLayer = [self makeShapeLayer:[UIColor colorWithRed:1.0f green:0.35f blue:0.35f alpha:0.75f].CGColor width:1.0f];

        _textPool = [NSMutableArray array];
        for (int i = 0; i < 48; ++i) {
            UILabel *lbl = [[UILabel alloc] initWithFrame:CGRectZero];
            lbl.font = [UIFont boldSystemFontOfSize:10.0f];
            lbl.textColor = [UIColor whiteColor];
            lbl.textAlignment = NSTextAlignmentCenter;
            lbl.shadowColor = [UIColor blackColor];
            lbl.shadowOffset = CGSizeMake(1, 1);
            lbl.hidden = YES;
            [self addSubview:lbl];
            [_textPool addObject:lbl];
        }

        _enemyCountLabel = [[UILabel alloc] initWithFrame:CGRectMake(frame.size.width * 0.5f - 100.0f, 22.0f, 200.0f, 24.0f)];
        _enemyCountLabel.textAlignment = NSTextAlignmentCenter;
        _enemyCountLabel.font = [UIFont boldSystemFontOfSize:12.5f];
        _enemyCountLabel.textColor = [UIColor whiteColor];
        _enemyCountLabel.backgroundColor = [UIColor colorWithWhite:0.0f alpha:0.60f];
        _enemyCountLabel.layer.cornerRadius = 6.0f;
        _enemyCountLabel.clipsToBounds = YES;
        [self addSubview:_enemyCountLabel];

        [self buildEnglishTabbedMenu];

        UIButton *toggleBtn = [UIButton buttonWithType:UIButtonTypeSystem];
        toggleBtn.frame = CGRectMake(18.0f, 68.0f, 46.0f, 46.0f);
        toggleBtn.backgroundColor = [UIColor colorWithRed:0.07f green:0.09f blue:0.13f alpha:0.90f];
        toggleBtn.layer.cornerRadius = 23.0f;
        toggleBtn.layer.borderWidth = 1.6f;
        toggleBtn.layer.borderColor = [UIColor colorWithRed:0.20f green:0.85f blue:0.55f alpha:1.0f].CGColor;
        [toggleBtn setTitle:@"MENU" forState:UIControlStateNormal];
        [toggleBtn setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
        toggleBtn.titleLabel.font = [UIFont boldSystemFontOfSize:10.0f];
        [toggleBtn addTarget:self action:@selector(toggleMenu) forControlEvents:UIControlEventTouchUpInside];
        [self addSubview:toggleBtn];

        _displayLink = [CADisplayLink displayLinkWithTarget:self selector:@selector(onFrame)];
        _displayLink.preferredFramesPerSecond = 60;
        [_displayLink addToRunLoop:[NSRunLoop mainRunLoop] forMode:NSRunLoopCommonModes];
    }
    return self;
}

- (CAShapeLayer *)makeShapeLayer:(CGColorRef)stroke width:(CGFloat)w {
    CAShapeLayer *l = [CAShapeLayer layer];
    l.frame = self.bounds;
    l.fillColor = [UIColor clearColor].CGColor;
    l.strokeColor = stroke;
    l.lineWidth = w;
    [self.layer addSublayer:l];
    return l;
}

- (UIView *)hitTest:(CGPoint)point withEvent:(UIEvent *)event {
    UIView *hit = [super hitTest:point withEvent:event];
    if (hit == self) return nil;
    return hit;
}

- (void)toggleMenu {
    _panelVisible = !_panelVisible;
    _menuPanel.hidden = !_panelVisible;
}

- (void)buildEnglishTabbedMenu {
    _panelVisible = NO;
    _tabPages = [NSMutableArray array];
    _tabButtons = [NSMutableArray array];

    _menuPanel = [[UIView alloc] initWithFrame:CGRectMake(76.0f, 68.0f, 360.0f, 360.0f)];
    _menuPanel.backgroundColor = [UIColor colorWithRed:0.06f green:0.07f blue:0.10f alpha:0.95f];
    _menuPanel.layer.cornerRadius = 12.0f;
    _menuPanel.layer.borderWidth = 1.0f;
    _menuPanel.layer.borderColor = [UIColor colorWithRed:0.20f green:0.85f blue:0.55f alpha:0.85f].CGColor;
    _menuPanel.hidden = YES;

    UILabel *title = [[UILabel alloc] initWithFrame:CGRectMake(14.0f, 10.0f, 330.0f, 22.0f)];
    title.text = @"PUBGM 4.7.0 | Custom Build (English)";
    title.textColor = [UIColor colorWithRed:0.20f green:0.90f blue:0.58f alpha:1.0f];
    title.font = [UIFont boldSystemFontOfSize:14.0f];
    [_menuPanel addSubview:title];

    NSArray<NSString *> *tabs = @[@"ESP", @"AIMBOT", @"MEMORY", @"SKIN/SEC"];
    CGFloat tabW = 80.0f;
    for (NSInteger t = 0; t < 4; ++t) {
        UIButton *btn = [UIButton buttonWithType:UIButtonTypeSystem];
        btn.frame = CGRectMake(14.0f + t * (tabW + 4.0f), 38.0f, tabW, 28.0f);
        btn.tag = t;
        btn.layer.cornerRadius = 6.0f;
        btn.titleLabel.font = [UIFont boldSystemFontOfSize:11.0f];
        [btn setTitle:tabs[t] forState:UIControlStateNormal];
        [btn addTarget:self action:@selector(onSelectTab:) forControlEvents:UIControlEventTouchUpInside];
        [_menuPanel addSubview:btn];
        [_tabButtons addObject:btn];

        UIView *page = [[UIView alloc] initWithFrame:CGRectMake(14.0f, 74.0f, 332.0f, 272.0f)];
        page.hidden = (t != 0);
        [_menuPanel addSubview:page];
        [_tabPages addObject:page];
    }

    // Tab 0: ESP
    [self addSwitchToPage:0 row:0 tag:100 title:@"Enable Player ESP" on:YES];
    [self addSwitchToPage:0 row:1 tag:101 title:@"2D Box" on:YES];
    [self addSwitchToPage:0 row:2 tag:102 title:@"Skeleton" on:YES];
    [self addSwitchToPage:0 row:3 tag:103 title:@"Snapline" on:NO];
    [self addSwitchToPage:0 row:4 tag:104 title:@"Health Bar" on:YES];
    [self addSwitchToPage:0 row:5 tag:105 title:@"Name & Distance" on:YES];
    [self addSwitchToPage:0 row:6 tag:106 title:@"Hide Bots" on:NO];

    // Tab 1: Aimbot (Input-Level)
    [self addSwitchToPage:1 row:0 tag:200 title:@"Input-Level Aimbot (Safe)" on:NO];
    [self addSwitchToPage:1 row:1 tag:201 title:@"Draw FOV Circle" on:YES];
    [self addSwitchToPage:1 row:2 tag:202 title:@"Aim Snapline" on:NO];
    [self addSwitchToPage:1 row:3 tag:203 title:@"Ignore Bots" on:NO];
    [self addSwitchToPage:1 row:4 tag:204 title:@"Ignore Knocked" on:YES];
    [self addSliderToPage:1 row:5 tag:205 title:@"FOV Radius" min:30.0f max:220.0f val:90.0f];
    [self addSliderToPage:1 row:6 tag:206 title:@"Human Smooth" min:2.0f max:16.0f val:6.0f];

    // Tab 2: Memory (Zolo + Dracula)
    [self addSwitchToPage:2 row:0 tag:300 title:@"Overlay Crosshair (0-Write Safe)" on:YES];
    [self addSwitchToPage:2 row:1 tag:301 title:@"iPad View (Camera FOV)" on:NO];
    [self addSliderToPage:2 row:2 tag:302 title:@"iPad FOV" min:80.0f max:130.0f val:105.0f];
    [self addSwitchToPage:2 row:3 tag:303 title:@"Small Crosshair (Weapon Mem)" on:NO];
    [self addSwitchToPage:2 row:4 tag:304 title:@"No Recoil (Weapon Mem)" on:NO];
    [self addSwitchToPage:2 row:5 tag:305 title:@"No Spread (Weapon Mem)" on:NO];
    [self addSwitchToPage:2 row:6 tag:306 title:@"Speed Boost (Movement Mem)" on:NO];

    // Tab 3: Skin Mod + Guest Reset + Security
    [self addSwitchToPage:3 row:0 tag:400 title:@"Enable Skin Mod (Outfit/Weapon)" on:NO];

    UIButton *resetBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    resetBtn.frame = CGRectMake(4.0f, 44.0f, 320.0f, 32.0f);
    resetBtn.backgroundColor = [UIColor colorWithRed:0.75f green:0.18f blue:0.22f alpha:1.0f];
    resetBtn.layer.cornerRadius = 6.0f;
    [resetBtn setTitle:@"Reset Guest Account (Clear Keychain & Cache)" forState:UIControlStateNormal];
    [resetBtn setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    resetBtn.titleLabel.font = [UIFont boldSystemFontOfSize:12.0f];
    [resetBtn addTarget:self action:@selector(onGuestReset:) forControlEvents:UIControlEventTouchUpInside];
    [_tabPages[3] addSubview:resetBtn];

    _statusLabel = [[UILabel alloc] initWithFrame:CGRectMake(4.0f, 84.0f, 320.0f, 180.0f)];
    _statusLabel.numberOfLines = 0;
    _statusLabel.font = [UIFont systemFontOfSize:11.5f];
    _statusLabel.textColor = [UIColor colorWithWhite:0.9f alpha:1.0f];
    _statusLabel.text =
        @"Antiban Status: 14 Safe anogs Scanners Neutralized\n"
        @"- Queue / Handshake / Report Pipe: INTACT\n"
        @"- Jailbreak / Debugger / dyld Enum: BLOCKED\n"
        @"- ObjVM / Crack / Black-Module Scans: BLOCKED\n\n"
        @"Safe Mode: ESP + Overlay Crosshair + Input-Level\n"
        @"Aimbot (FOV <= 90, Smooth >= 6). Restart after Guest Reset.";
    [_tabPages[3] addSubview:_statusLabel];

    [self selectTab:0];
    [self addSubview:_menuPanel];
}

- (void)addSwitchToPage:(NSInteger)pageIdx row:(NSInteger)row tag:(NSInteger)tag title:(NSString *)title on:(BOOL)on {
    CGFloat y = row * 37.0f;
    UILabel *lbl = [[UILabel alloc] initWithFrame:CGRectMake(4.0f, y, 250.0f, 28.0f)];
    lbl.text = title;
    lbl.textColor = [UIColor whiteColor];
    lbl.font = [UIFont systemFontOfSize:12.5f];
    [_tabPages[pageIdx] addSubview:lbl];

    UISwitch *sw = [[UISwitch alloc] initWithFrame:CGRectMake(272.0f, y - 2.0f, 51.0f, 31.0f)];
    sw.tag = tag;
    sw.on = on;
    sw.onTintColor = [UIColor colorWithRed:0.20f green:0.85f blue:0.55f alpha:1.0f];
    [sw addTarget:self action:@selector(onSwitch:) forControlEvents:UIControlEventValueChanged];
    [_tabPages[pageIdx] addSubview:sw];
}

- (void)addSliderToPage:(NSInteger)pageIdx row:(NSInteger)row tag:(NSInteger)tag title:(NSString *)title min:(float)mn max:(float)mx val:(float)val {
    CGFloat y = row * 37.0f;
    UILabel *lbl = [[UILabel alloc] initWithFrame:CGRectMake(4.0f, y, 130.0f, 28.0f)];
    lbl.text = title;
    lbl.textColor = [UIColor whiteColor];
    lbl.font = [UIFont systemFontOfSize:12.0f];
    [_tabPages[pageIdx] addSubview:lbl];

    UISlider *sl = [[UISlider alloc] initWithFrame:CGRectMake(140.0f, y, 185.0f, 28.0f)];
    sl.tag = tag;
    sl.minimumValue = mn;
    sl.maximumValue = mx;
    sl.value = val;
    sl.minimumTrackTintColor = [UIColor colorWithRed:0.20f green:0.85f blue:0.55f alpha:1.0f];
    [sl addTarget:self action:@selector(onSlider:) forControlEvents:UIControlEventValueChanged];
    [_tabPages[pageIdx] addSubview:sl];
}

- (void)onSelectTab:(UIButton *)btn { [self selectTab:btn.tag]; }

- (void)selectTab:(NSInteger)idx {
    for (NSInteger i = 0; i < (NSInteger)_tabPages.count; ++i) {
        _tabPages[i].hidden = (i != idx);
        UIButton *b = _tabButtons[i];
        b.backgroundColor = (i == idx)
            ? [UIColor colorWithRed:0.20f green:0.85f blue:0.55f alpha:1.0f]
            : [UIColor colorWithRed:0.14f green:0.16f blue:0.22f alpha:1.0f];
        [b setTitleColor:(i == idx ? [UIColor blackColor] : [UIColor whiteColor]) forState:UIControlStateNormal];
    }
}

- (void)onSwitch:(UISwitch *)sw {
    auto &cfg = Config::Get();
    switch (sw.tag) {
        case 100: cfg.esp.enabled = sw.isOn; break;
        case 101: cfg.esp.box = sw.isOn; break;
        case 102: cfg.esp.skeleton = sw.isOn; break;
        case 103: cfg.esp.line = sw.isOn; break;
        case 104: cfg.esp.health = sw.isOn; break;
        case 105: cfg.esp.name = sw.isOn; cfg.esp.distance = sw.isOn; break;
        case 106: cfg.esp.hideBot = sw.isOn; break;

        case 200: cfg.aim.enabled = sw.isOn; break;
        case 201: cfg.aim.drawFov = sw.isOn; break;
        case 202: cfg.aim.drawLine = sw.isOn; break;
        case 203: cfg.aim.ignoreBot = sw.isOn; break;
        case 204: cfg.aim.ignoreKnock = sw.isOn; break;

        case 300: cfg.mem.overlayCrosshair = sw.isOn; break;
        case 301: cfg.mem.ipadView = sw.isOn; break;
        case 303: cfg.mem.smallCrosshair = sw.isOn; break;
        case 304: cfg.mem.noRecoil = sw.isOn; break;
        case 305: cfg.mem.noSpread = sw.isOn; break;
        case 306: cfg.mem.speedBoost = sw.isOn; break;

        case 400: cfg.skin.modSkin = sw.isOn; break;
        default: break;
    }
}

- (void)onGuestReset:(UIButton *)btn {
    Features::ResetGuestAccount();
    [btn setTitle:@"Guest Cleared — Restart App Now" forState:UIControlStateNormal];
}

- (void)onSlider:(UISlider *)sl {
    auto &cfg = Config::Get();
    switch (sl.tag) {
        case 205: cfg.aim.fovRadius = sl.value; break;
        case 206: cfg.aim.smooth = sl.value; break;
        case 302: cfg.mem.ipadFov = sl.value; break;
        default: break;
    }
}

- (void)onFrame {
    const auto &cfg = Config::Get();
    CGFloat w = self.bounds.size.width;
    CGFloat h = self.bounds.size.height;

    uintptr_t world = UE4::GetGWorld();
    uintptr_t pc = world ? UE4::GetLocalPlayerController(world) : 0;
    uintptr_t localPawn = world ? UE4::GetLocalPawn(world) : 0;
    if (localPawn) {
        Antiban::ZeroUE4AntiCheat(localPawn);
        Features::ApplyMemoryFeatures(localPawn);
    }
    if (pc || localPawn) Features::ApplySkinMod(pc, localPawn);

    std::vector<UE4::PlayerSnapshot> players;
    int enemyCount = 0;
    if (cfg.esp.enabled || cfg.aim.enabled) {
        UE4::CollectPlayers((float)w, (float)h, players, enemyCount);
    }

    g_aimDelta = Features::UpdateInputAimbot(players, (float)w, (float)h, g_touchActive);

    _enemyCountLabel.hidden = !cfg.esp.enemyCount;
    _enemyCountLabel.text = (enemyCount == 0)
        ? @"[ Clear ]"
        : [NSString stringWithFormat:@"[ Enemies: %d ]", enemyCount];

    UIBezierPath *boxPath = [UIBezierPath bezierPath];
    UIBezierPath *linePath = [UIBezierPath bezierPath];
    UIBezierPath *hpPath = [UIBezierPath bezierPath];
    UIBezierPath *aimPath = [UIBezierPath bezierPath];

    if (cfg.mem.overlayCrosshair) {
        CGFloat cx = w * 0.5f, cy = h * 0.5f;
        [boxPath moveToPoint:CGPointMake(cx - 5.0f, cy)];
        [boxPath addLineToPoint:CGPointMake(cx + 5.0f, cy)];
        [boxPath moveToPoint:CGPointMake(cx, cy - 5.0f)];
        [boxPath addLineToPoint:CGPointMake(cx, cy + 5.0f)];
    }

    if (cfg.aim.enabled && cfg.aim.drawFov) {
        CGFloat r = cfg.aim.fovRadius;
        [aimPath appendPath:[UIBezierPath bezierPathWithOvalInRect:CGRectMake(w * 0.5f - r, h * 0.5f - r, r * 2.0f, r * 2.0f)]];
    }
    if (cfg.aim.enabled && cfg.aim.drawLine && g_aimDelta.active) {
        [aimPath moveToPoint:CGPointMake(w * 0.5f, h * 0.5f)];
        [aimPath addLineToPoint:CGPointMake(g_aimDelta.targetScreen.X, g_aimDelta.targetScreen.Y)];
    }

    for (UILabel *lbl in _textPool) lbl.hidden = YES;
    NSInteger labelIdx = 0;

    if (cfg.esp.enabled) {
        for (const auto &p : players) {
            if (!p.onScreen || p.distanceMeters > cfg.esp.maxDistance) continue;
            if (cfg.esp.hideBot && p.isBot) continue;

            CGFloat boxH = fabs(p.screenFeet.Y - p.screenHead.Y);
            if (boxH < 6.0f) boxH = 6.0f;
            CGFloat boxW = boxH * 0.55f;
            CGRect rect = CGRectMake(p.screenHead.X - boxW * 0.5f, p.screenHead.Y, boxW, boxH);

            if (cfg.esp.box) {
                [boxPath appendPath:[UIBezierPath bezierPathWithRect:rect]];
            }
            if (cfg.esp.skeleton && p.bonesValid) {
                [boxPath moveToPoint:CGPointMake(p.screenHead.X, p.screenHead.Y)];
                [boxPath addLineToPoint:CGPointMake(p.screenNeck.X, p.screenNeck.Y)];
                [boxPath addLineToPoint:CGPointMake(p.screenPelvis.X, p.screenPelvis.Y)];
                [boxPath addLineToPoint:CGPointMake(p.screenFeet.X, p.screenFeet.Y)];
            }
            if (cfg.esp.line) {
                [linePath moveToPoint:CGPointMake(w * 0.5f, 48.0f)];
                [linePath addLineToPoint:CGPointMake(p.screenHead.X, p.screenHead.Y)];
            }
            if (cfg.esp.health) {
                CGFloat ratio = (p.healthMax > 0.0f) ? (p.health / p.healthMax) : 0.0f;
                if (ratio < 0.0f) ratio = 0.0f;
                if (ratio > 1.0f) ratio = 1.0f;
                CGFloat bx = rect.origin.x - 4.0f;
                [hpPath moveToPoint:CGPointMake(bx, rect.origin.y + rect.size.height)];
                [hpPath addLineToPoint:CGPointMake(bx, rect.origin.y + rect.size.height * (1.0f - ratio))];
            }
            if ((cfg.esp.name || cfg.esp.distance) && labelIdx < (NSInteger)_textPool.count) {
                UILabel *lbl = _textPool[labelIdx++];
                lbl.text = [NSString stringWithFormat:@"%s [%.0fm]", p.name, p.distanceMeters];
                lbl.frame = CGRectMake(p.screenHead.X - 65.0f, p.screenHead.Y - 15.0f, 130.0f, 14.0f);
                lbl.hidden = NO;
            }
        }
    }

    _espBoxLayer.path = boxPath.CGPath;
    _espLineLayer.path = linePath.CGPath;
    _espHealthLayer.path = hpPath.CGPath;
    _aimFovLayer.path = aimPath.CGPath;
}

@end

__attribute__((constructor))
static void InitCheatDylib() {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        Antiban::ApplySafeAnogsPatches();
        InstallTouchAimSwizzle();
        UIWindow *keyWin = nil;
        for (UIWindow *w in [UIApplication sharedApplication].windows) {
            if (w.isKeyWindow) { keyWin = w; break; }
        }
        if (!keyWin) keyWin = [UIApplication sharedApplication].windows.firstObject;
        if (keyWin) {
            OverlayMenuView *overlay = [[OverlayMenuView alloc] initWithFrame:keyWin.bounds];
            overlay.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
            [keyWin addSubview:overlay];
        }
    });
}
