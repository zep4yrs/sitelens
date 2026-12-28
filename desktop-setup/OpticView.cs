using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;
using Avalonia.Threading;
using Avalonia.VisualTree;
using System.Diagnostics;

namespace SiteLens.Setup;

// All geometry is original. The brand icon lives in the caption. The two pages
// and lens are drawn as separate objects, so resizing and motion stay crisp.
public sealed class OpticView : Control
{
    private static SolidColorBrush Ink(string color) => new(Color.Parse(color));
    private static LinearGradientBrush Light(params string[] colors)
    {
        var b = new LinearGradientBrush
        {
            StartPoint = new RelativePoint(0.1, 0.02, RelativeUnit.Relative),
            EndPoint = new RelativePoint(0.82, 1, RelativeUnit.Relative)
        };
        for (var i=0; i<colors.Length; i++) b.GradientStops.Add(new GradientStop(Color.Parse(colors[i]), (double)i/(colors.Length-1)));
        return b;
    }

    private readonly Stopwatch watch = new();
    private readonly DispatcherTimer motion = new() { Interval = TimeSpan.FromMilliseconds(1000.0/48) };
    private readonly LinearGradientBrush rear = Light("#88CEFF","#337BFF","#2359E1","#133B9E");
    private readonly LinearGradientBrush sheet = Light("#FFFFFF","#F1F8FF","#CCE0FF","#97BAF2");
    private readonly LinearGradientBrush lens = Light("#FAFDFF","#D4EDFF","#9BC3FF");
    private readonly LinearGradientBrush rim = Light("#E9F7FF","#5E95FD","#214FC1","#A4E7FF","#FFFFFF");
    private readonly LinearGradientBrush grip = Light("#2052AF","#559BFF","#153BA5");
    private readonly Pen white = new(Ink("#AFFFFFFF"),1.15);
    private readonly Pen blue = new(Ink("#7D3573E1"),1.1);
    private readonly Pen arc = new(Ink("#6DCDF1"),2.2, lineCap:PenLineCap.Round);
    private readonly Pen code = new(Ink("#1E56D4"),4.6, lineCap:PenLineCap.Round, lineJoin:PenLineJoin.Round);
    private readonly Pen done = new(Ink("#1859CC"),5.1, lineCap:PenLineCap.Round, lineJoin:PenLineJoin.Round);
    private readonly IBrush dot = Ink("#5482A3D7");
    private readonly IBrush perforation = Ink("#47CCE8FF");
    private readonly IBrush[] shade = Enumerable.Range(0,6).Select(i=>(IBrush)Ink("#081C4A9A")).ToArray();
    private readonly StreamGeometry chevron = StreamGeometry.Parse("M -13,-11 L -24,0 L -13,11 M 14,-11 L 25,0 L 14,11 M 5,-18 L -4,18");
    private readonly StreamGeometry tick = StreamGeometry.Parse("M -20,1 L -6,15 L 22,-14");
    private readonly StreamGeometry glint = StreamGeometry.Parse("M -37,-12 A 39,39 0 0 1 22,-32");
    private readonly StreamGeometry tracer = StreamGeometry.Parse("M -42,-30 A 52,52 0 0 1 8,-51");
    private readonly StreamGeometry marks = StreamGeometry.Parse("M 3,19 V 3 H 19 M 97,3 H 113 V 19 M 3,96 V 112 H 19 M 97,112 H 113 V 96");
    private double? fixedTime;
    private bool busy, success;
    internal bool MotionAllowed { get; set; } = true;

    public OpticView()
    {
        motion.Tick += (_, _) =>
        {
            if (!busy && watch.Elapsed.TotalSeconds>2.6) motion.Stop();
            InvalidateVisual();
        };
    }

    public void SetState(bool inProgress, bool complete)
    {
        busy=inProgress; success=complete;
        watch.Restart();
        if (MotionAllowed && fixedTime==null && this.IsAttachedToVisualTree()) motion.Start();
        InvalidateVisual();
    }

    internal void Freeze(double value) { fixedTime=value; motion.Stop(); InvalidateVisual(); }

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        SetState(busy,success);
    }
    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        motion.Stop(); watch.Stop(); base.OnDetachedFromVisualTree(e);
    }

    private void Page(DrawingContext ctx, double x, double y, bool front)
    {
        var w=front?177:175;
        var box=new Rect(0,0,w,110);
        using var tx=ctx.PushTransform(new Matrix(1,-.25,.035,1,x,y));
        for (int i=0;i<shade.Length;i++)
            ctx.DrawRectangle(shade[i],null,new Rect(-2-i,6+i,w+3+i*2,111+i),14,14);
        ctx.DrawRectangle(Ink(front?"#6D9DEC":"#123CA7"),null,new Rect(-2,4,w+1,110),13,13);
        ctx.DrawRectangle(front?sheet:rear,white,box,12,12);
        ctx.DrawRectangle(null,front?white:new Pen(Ink("#6EB4E5FF"),1),new Rect(4,4,w-8,102),9,9);
        ctx.DrawLine(front?new Pen(Ink("#BDD3F1"),1):new Pen(Ink("#6BBEDAFF"),1),new Point(2,23),new Point(w-2,23));
        for(int i=0;i<3;i++) ctx.DrawEllipse(Ink(front?"#86A3D2":"#DAEDFF"),null,new Point(14+i*9,13),2.4,2.4);
        if(front)
        {
            double[] widths=[83,119,132,96,50];
            for(int i=0;i<widths.Length;i++)
                ctx.DrawRectangle(Ink(i==0?"#245BDE":"#A3BDE0"),null,new Rect(14,36+i*13,widths[i],i==0?5:3.6),2,2);
        }
        else for(int x1=12;x1<152;x1+=9)
            for(int y1=32;y1<90;y1+=9)
                ctx.DrawEllipse(perforation,null,new Point(x1,y1),.8,.8);
    }

    public override void Render(DrawingContext ctx)
    {
        base.Render(ctx);
        var t=fixedTime??(MotionAllowed?watch.Elapsed.TotalSeconds:2.6);
        var p=1-Math.Pow(1-Math.Clamp(t/.86,0,1),3);
        var lift=busy&&MotionAllowed?3*Math.Sin(t*4.2):0;
        var scale=Math.Min(Bounds.Width/321,Bounds.Height/237);
        using var layout=ctx.PushTransform(Matrix.CreateScale(scale,scale));
        for(int col=0;col<21;col++)
        for(int row=0;row<14;row++)
        {
            if((col<5 && row<4)||(col>17 && row>10)||(col<3 && row>9)) continue;
            ctx.DrawEllipse(dot,null,new Point(18+col*14.8,13+row*15.5),.9,.9);
        }
        Page(ctx,33+12*(1-p),67+lift-18*(1-p),false);
        Page(ctx,69-11*(1-p),108+13*(1-p),true);
        double cx=202+40*(1-p), cy=122-25*(1-p)-lift;
        using var move=ctx.PushTransform(Matrix.CreateTranslation(cx,cy));
        using(ctx.PushTransform(Matrix.CreateTranslation(-58,-57))) ctx.DrawGeometry(null,blue,marks);
        ctx.DrawLine(new Pen(Ink("#15327E"),21,lineCap:PenLineCap.Round),new Point(34,36),new Point(74,76));
        ctx.DrawLine(new Pen(grip,19,lineCap:PenLineCap.Round),new Point(34,32),new Point(74,72));
        ctx.DrawLine(new Pen(Ink("#E8F5FF"),6,lineCap:PenLineCap.Round),new Point(35,30),new Point(76,70));
        for(int i=0;i<6;i++) ctx.DrawEllipse(Ink("#0C204BB6"),null,new Point(-1,7+i),54+i*.7,54+i*.7);
        ctx.DrawEllipse(Ink("#1A46AC"),null,new Point(-2,3),52,52);
        ctx.DrawEllipse(rim,white,default,52,52);
        ctx.DrawEllipse(lens,new Pen(Ink("#225CCA"),2.3),default,45,45);
        ctx.DrawGeometry(null,new Pen(Ink("#BFFFFFFF"),2.2,lineCap:PenLineCap.Round),glint);
        ctx.DrawGeometry(null,success?done:code,success?tick:chevron);
        using (ctx.PushTransform(Matrix.CreateRotation(busy&&MotionAllowed?t*3.8:-1.1+1.1*p)))
        {
            ctx.DrawGeometry(null,arc,tracer);
            ctx.DrawEllipse(Brushes.White,white,new Point(8,-51),2.5,2.5);
        }
    }
}
